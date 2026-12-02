//! `verify` on libraries made from `testdata/turbolib/verify.lib`'s
//! members: the library as `lib.exe` wrote it, rewritten as turbolib's
//! folds would (correctly, and broken in each way the checks look for),
//! and archived again by a small Microsoft-dialect writer here.

use turbonop_coff::{Machine, StorageClass, weak_search};

use super::*;
use std::borrow::Cow;
use turbonop_coff_object::{Aux, Object, SectionNumber, Symbol, SymbolId};

fn fixture(name: &str) -> Vec<u8> {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../../testdata/turbolib")
        .join(name);
    std::fs::read(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()))
}

/// The fixture library's members, as (name, data).
fn members() -> Vec<(Vec<u8>, Vec<u8>)> {
    let lib = fixture("verify.lib");
    let a = Archive::parse(&lib).unwrap();
    a.files()
        .map(|m| (m.name.to_vec(), m.data.to_vec()))
        .collect()
}

/// Each member's indexed names, sent to the first definer.
fn first_definers(members: &[(Vec<u8>, Vec<u8>)]) -> Vec<(Vec<u8>, usize)> {
    let mut seen = std::collections::HashSet::new();
    let mut out = Vec::new();
    for (i, (_, data)) in members.iter().enumerate() {
        let names: Vec<Vec<u8>> = match member::read(data) {
            Body::Coff(c) => c.definitions.iter().map(|d| d.name.to_vec()).collect(),
            Body::Import(n) => n.iter().map(|n| n.to_vec()).collect(),
            _ => Vec::new(),
        };
        for n in names {
            if seen.insert(n.clone()) {
                out.push((n, i));
            }
        }
    }
    out
}

/// An archive of `members` in the Microsoft dialect: both linker members
/// (from `index`, as (name, member number), or else
/// [`first_definers`]), the long names, and the members. A `/GL`
/// member's names come from the fixture's own index.
pub(crate) fn archive(
    members: &[(Vec<u8>, Vec<u8>)],
    index: Option<Vec<(Vec<u8>, usize)>>,
) -> Vec<u8> {
    let index = index.unwrap_or_else(|| {
        let mut index = first_definers(members);
        if let Some(gl) = members.iter().position(|(n, _)| n == b"gl.obj") {
            index.push((b"?gl_value@@YAHH@Z".to_vec(), gl));
        }
        index
    });
    let header = |name: &[u8], size: usize| -> Vec<u8> {
        let mut h = Vec::new();
        h.extend_from_slice(format!("{:<16}", String::from_utf8_lossy(name)).as_bytes());
        h.extend_from_slice(
            format!("{:<12}{:<6}{:<6}{:<8}{:<10}`\n", -1, "", "", 0, size).as_bytes(),
        );
        assert_eq!(h.len(), 60);
        h
    };
    let pad = |n: usize| n + (n & 1);
    let names_len: usize = index.iter().map(|(n, _)| n.len() + 1).sum();
    let first_size = 4 + 4 * index.len() + names_len;
    let second_size = 4 + 4 * members.len() + 4 + 2 * index.len() + names_len;
    let mut long = Vec::new();
    let mut fields = Vec::new();
    for (name, _) in members {
        if name.len() > 15 {
            fields.push(format!("/{}", long.len()).into_bytes());
            long.extend_from_slice(name);
            long.push(0);
        } else {
            fields.push([&name[..], b"/"].concat());
        }
    }
    let mut at = 8 + 60 + pad(first_size) + 60 + pad(second_size);
    if !long.is_empty() {
        at += 60 + pad(long.len());
    }
    let mut offsets = Vec::new();
    for (_, data) in members {
        offsets.push(at as u32);
        at += 60 + pad(data.len());
    }
    let even = |out: &mut Vec<u8>| {
        if out.len() & 1 == 1 {
            out.push(b'\n');
        }
    };
    let mut out = b"!<arch>\n".to_vec();
    out.extend(header(b"/", first_size));
    out.extend((index.len() as u32).to_be_bytes());
    for (_, m) in &index {
        out.extend(offsets[*m].to_be_bytes());
    }
    for (n, _) in &index {
        out.extend_from_slice(n);
        out.push(0);
    }
    even(&mut out);
    let mut sorted: Vec<&(Vec<u8>, usize)> = index.iter().collect();
    sorted.sort_by(|a, b| a.0.cmp(&b.0));
    out.extend(header(b"/", second_size));
    out.extend((members.len() as u32).to_le_bytes());
    for o in &offsets {
        out.extend(o.to_le_bytes());
    }
    out.extend((index.len() as u32).to_le_bytes());
    for (_, m) in &sorted {
        out.extend((*m as u16 + 1).to_le_bytes());
    }
    for (n, _) in &sorted {
        out.extend_from_slice(n);
        out.push(0);
    }
    even(&mut out);
    if !long.is_empty() {
        out.extend(header(b"//", long.len()));
        out.extend_from_slice(&long);
        even(&mut out);
    }
    for (k, (field, (_, data))) in fields.iter().zip(members).enumerate() {
        assert_eq!(offsets[k] as usize, out.len());
        out.extend(header(field, data.len()));
        out.extend_from_slice(data);
        even(&mut out);
    }
    out
}

fn verify_with(original: &[u8], rewritten: &[u8], pull: Pull) -> Report {
    super::verify(
        original,
        rewritten,
        &Options {
            pull,
            ..Options::default()
        },
    )
    .unwrap()
}

/// Asserts that the report fails exactly the categories `want`.
pub(crate) fn fails(report: &Report, want: &[&str]) {
    let got: Vec<&str> = report
        .findings()
        .filter(|(s, _, _)| *s == crate::report::Severity::Failure)
        .map(|(_, c, _)| c)
        .collect();
    let mut want: Vec<&str> = want.to_vec();
    want.sort_unstable();
    assert_eq!(got, want, "{}", report.text());
}

const SHARED_ADD: &[u8] = b"?shared_add@@YAHHH@Z";
const TWICE: &[u8] = b"??$twice@H@@YAHH@Z";
const ANCHOR: &[u8] = b"__turbolib$anchor$0";
/// The anchor of the synthesized member for a.obj and b.obj alone (which
/// alone hold `twice<int>`).
const ANCHOR_AB: &[u8] = b"__turbolib$anchor$ab";

/// `data` with one more undefined reference, to `anchor`.
fn anchoring(data: &[u8], anchor: &[u8]) -> Vec<u8> {
    let mut o = Object::parse(data).unwrap().into_owned();
    o.push_symbol(Symbol::new(
        anchor.to_vec(),
        0,
        SectionNumber::Undefined,
        0,
        StorageClass::EXTERNAL,
    ));
    o.write().unwrap()
}

/// The sections of `leader`'s unit in `o`: its section, then its
/// associative sections (transitively), in section order.
fn unit_sections(o: &Object<'_>, leader: &[u8]) -> Vec<usize> {
    let s = o
        .symbols
        .iter()
        .find(|s| s.name == leader && s.section_definition().is_none())
        .and_then(|s| s.section.id())
        .unwrap()
        .index();
    let mut out = vec![s];
    loop {
        let before = out.len();
        for sym in &o.symbols {
            if let (Some(id), Some(d)) = (sym.section.id(), sym.section_definition())
                && d.selection == turbonop_coff::ComdatSelection::ASSOCIATIVE
                && d.number.is_some_and(|n| out.contains(&n.index()))
                && !out.contains(&id.index())
            {
                out.push(id.index());
            }
        }
        if out.len() == before {
            break;
        }
    }
    out.sort_unstable();
    out
}

/// Rewrites `o`'s index tables (`.gfids$y`, ...), whose entries are
/// symbol table indices, for the edits since `before` (each symbol's
/// index then) that `renumbering` (if any symbols went) describes.
fn renumber_tables(
    o: &mut Object<'_>,
    before: &[u32],
    renumbering: Option<&turbonop_coff_object::Renumbering>,
) {
    let after = o.symbol_table_indices();
    for s in &mut o.sections {
        if !member::INDEX_TABLES.contains(&s.name.as_bytes()) {
            continue;
        }
        let mut bytes = s.bytes().to_vec();
        for e in bytes.as_chunks_mut::<4>().0 {
            let old = u32::from_le_bytes([e[0], e[1], e[2], e[3]]);
            let id = SymbolId(before.binary_search(&old).unwrap() as u32);
            let id = renumbering.map_or(Some(id), |r| r.symbol(id)).unwrap();
            e.copy_from_slice(&after[id.index()].to_le_bytes());
        }
        s.data = turbonop_coff_object::SectionData::Bytes(Cow::Owned(bytes));
    }
}

/// `data` without the units of `leaders`, each leader left an undefined
/// external (or, with `weak`, a NOLIBRARY weak external whose default is
/// its renamed copy), and with an undefined reference to `anchor`.
fn without(data: &[u8], leaders: &[&[u8]], weak: bool, anchor: Option<&[u8]>) -> Vec<u8> {
    let mut o = Object::parse(data).unwrap();
    let before = o.symbol_table_indices();
    let mut gone = Vec::new();
    for l in leaders {
        gone.extend(unit_sections(&o, l));
    }
    for l in leaders {
        let i = o.symbols.iter().position(|s| s.name == *l).unwrap();
        if weak {
            let alt = o.push_symbol(Symbol::new(
                [RENAMED, l].concat(),
                0,
                SectionNumber::Undefined,
                0,
                StorageClass::EXTERNAL,
            ));
            let s = &mut o.symbols[i];
            s.section = SectionNumber::Undefined;
            s.value = 0;
            s.storage_class = StorageClass::WEAK_EXTERNAL;
            s.aux = Aux::WeakExternal(turbonop_coff_object::WeakExternal {
                tag: alt,
                search: weak_search::NOLIBRARY,
            });
        } else {
            let s = &mut o.symbols[i];
            s.section = SectionNumber::Undefined;
            s.value = 0;
            s.aux = Aux::None;
        }
    }
    let renumbering = o
        .remove_sections(|id, _| gone.contains(&id.index()))
        .unwrap();
    renumber_tables(&mut o, &before, Some(&renumbering));
    if let Some(a) = anchor {
        o.push_symbol(Symbol::new(
            a.to_vec(),
            0,
            SectionNumber::Undefined,
            0,
            StorageClass::EXTERNAL,
        ));
    }
    o.write().unwrap()
}

/// A synthesized member: the units of `leaders` copied out of `data`
/// (with `.drectve` and `@feat.00`), each leader renamed if `rename`, and
/// a defined anchor.
fn synthesized(data: &[u8], leaders: &[&[u8]], rename: bool, anchor: &[u8]) -> Vec<u8> {
    let mut o = Object::parse(data).unwrap();
    let before = o.symbol_table_indices();
    let mut keep = Vec::new();
    for l in leaders {
        keep.extend(unit_sections(&o, l));
    }
    for (i, s) in o.sections.iter().enumerate() {
        if s.name == b".drectve" {
            keep.push(i);
        }
    }
    // Symbols the kept sections refer to, defined in sections that go,
    // become undefined externals.
    let referenced: std::collections::HashSet<SymbolId> = keep
        .iter()
        .flat_map(|&s| o.sections[s].relocations.iter().map(|r| r.symbol))
        .collect();
    for id in &referenced {
        let s = &mut o.symbols[id.index()];
        if let Some(sec) = s.section.id()
            && !keep.contains(&sec.index())
        {
            assert!(s.is_external(), "a unit reaching a static");
            s.section = SectionNumber::Undefined;
            s.value = 0;
            s.aux = Aux::None;
        }
    }
    let renumbering = o
        .retain(
            |id, _| keep.contains(&id.index()),
            |id, s| match s.section {
                SectionNumber::Section(sec) => keep.contains(&sec.index()),
                SectionNumber::Absolute => s.name == b"@feat.00",
                _ => referenced.contains(&id),
            },
        )
        .unwrap();
    renumber_tables(&mut o, &before, Some(&renumbering));
    if rename {
        for l in leaders {
            let s = o.symbols.iter_mut().find(|s| s.name == *l).unwrap();
            s.name.set([RENAMED, l].concat());
        }
    }
    o.push_symbol(Symbol::new(
        anchor.to_vec(),
        0,
        SectionNumber::Absolute,
        0,
        StorageClass::EXTERNAL,
    ));
    o.write().unwrap()
}

fn find(members: &[(Vec<u8>, Vec<u8>)], name: &[u8]) -> usize {
    members.iter().position(|(n, _)| n == name).unwrap()
}

/// The fixture's members with `shared_add` folded out of a.obj, b.obj,
/// and c.obj into one synthesized member, and `twice<int>` out of a.obj
/// and b.obj (which alone hold it) into another, every leader left
/// undefined (`--pull=relaxed`'s rewriting).
fn folded() -> Vec<(Vec<u8>, Vec<u8>)> {
    let mut m = members();
    let c = find(&m, b"c.obj");
    let b = find(&m, b"b.obj");
    let s = synthesized(&m[b].1, &[SHARED_ADD], false, ANCHOR);
    let t = synthesized(&m[b].1, &[TWICE], false, ANCHOR_AB);
    for name in [&b"a.obj"[..], b"b.obj"] {
        let i = find(&m, name);
        m[i].1 = anchoring(
            &without(&m[i].1, &[SHARED_ADD, TWICE], false, Some(ANCHOR)),
            ANCHOR_AB,
        );
    }
    m[c].1 = without(&m[c].1, &[SHARED_ADD], false, Some(ANCHOR));
    m.push((b"turbolib-0.obj".to_vec(), s));
    m.push((b"turbolib-ab.obj".to_vec(), t));
    m
}

/// The fold with both COMDATs in one synthesized member, which c.obj
/// anchors though it never held `twice<int>`: a merge of two members'
/// sets, which a link loading c.obj alone would get `twice<int>` from.
fn merged() -> Vec<(Vec<u8>, Vec<u8>)> {
    let mut m = members();
    let c = find(&m, b"c.obj");
    let b = find(&m, b"b.obj");
    let s = synthesized(&m[b].1, &[SHARED_ADD, TWICE], false, ANCHOR);
    for name in [&b"a.obj"[..], b"b.obj"] {
        let i = find(&m, name);
        m[i].1 = without(&m[i].1, &[SHARED_ADD, TWICE], false, Some(ANCHOR));
    }
    m[c].1 = without(&m[c].1, &[SHARED_ADD], false, Some(ANCHOR));
    m.push((b"turbolib-0.obj".to_vec(), s));
    m
}

/// A partial fold, as `--max-members` makes: `shared_add` folded out of
/// a.obj and b.obj only, c.obj keeping its copy as it was.
fn partially_folded() -> Vec<(Vec<u8>, Vec<u8>)> {
    let mut m = members();
    let b = find(&m, b"b.obj");
    let s = synthesized(&m[b].1, &[SHARED_ADD, TWICE], false, ANCHOR);
    for name in [&b"a.obj"[..], b"b.obj"] {
        let i = find(&m, name);
        m[i].1 = without(&m[i].1, &[SHARED_ADD, TWICE], false, Some(ANCHOR));
    }
    m.push((b"turbolib-0.obj".to_vec(), s));
    m
}

#[test]
fn a_merge_of_two_sets_is_caught_and_a_partial_fold_passes() {
    let lib = fixture("verify.lib");
    // (Under preserve, these folds' undefined names change the index too.)
    let r = verify_with(&lib, &archive(&merged(), None), Pull::Preserve);
    assert!(
        r.failed("synthesized members' COMDATs a member anchoring them didn't have"),
        "{}",
        r.text()
    );
    {
        let pull = Pull::Relaxed;
        let r = verify_with(&lib, &archive(&merged(), None), pull);
        fails(
            &r,
            &["synthesized members' COMDATs a member anchoring them didn't have"],
        );
        let f = r
            .finding(
                crate::report::Severity::Failure,
                "synthesized members' COMDATs a member anchoring them didn't have",
            )
            .unwrap();
        assert_eq!(f.count, 1, "{}", r.text());
        let r = verify_with(&lib, &archive(&partially_folded(), None), pull);
        fails(&r, &[]);
        assert_eq!(r.checked_count("COMDATs moved out of original members"), 4);
        assert_eq!(
            r.checked_count("synthesized members' COMDATs each anchoring member had"),
            4
        );
    }
}

/// The weak-external technique, which turbolib never shipped (it failed
/// in link.exe): c.obj, the definer the index names for `shared_add`,
/// keeps its copy, and so does b.obj, the definer of `twice<int>`; the
/// others get `NOLIBRARY` weak externals whose default is the synthesized
/// member's renamed copy.
fn folded_with_weak_externals() -> Vec<(Vec<u8>, Vec<u8>)> {
    let mut m = members();
    let b = find(&m, b"b.obj");
    let s = synthesized(&m[b].1, &[SHARED_ADD, TWICE], true, ANCHOR);
    let a = find(&m, b"a.obj");
    m[a].1 = without(&m[a].1, &[SHARED_ADD, TWICE], true, Some(ANCHOR));
    m[b].1 = without(&m[b].1, &[SHARED_ADD], true, Some(ANCHOR));
    m.push((b"turbolib-0.obj".to_vec(), s));
    m
}

#[test]
fn the_fixture_is_equivalent_to_itself_and_to_our_archive_of_it() {
    let lib = fixture("verify.lib");
    let r = verify_with(&lib, &lib, Pull::Preserve);
    fails(&r, &[]);
    assert_eq!(r.checked_count("original members"), 9);
    assert_eq!(r.checked_count("members passed through"), 3);
    assert_eq!(r.checked_count("original index entries"), 26);
    // Our writer's archive of the same members.
    let ours = archive(&members(), None);
    fails(&verify_with(&lib, &ours, Pull::Preserve), &[]);
}

#[test]
fn a_correct_fold_passes_and_preserve_keeps_every_index_entry() {
    let lib = fixture("verify.lib");
    let ours = archive(&folded(), None);
    let r = verify_with(&lib, &ours, Pull::Relaxed);
    fails(&r, &[]);
    assert_eq!(r.checked_count("synthesized members"), 2);
    assert_eq!(r.checked_count("COMDATs moved out of original members"), 5);
    assert!(
        r.finding(
            crate::report::Severity::Expected,
            "symbols the index sends to another member (--pull=relaxed allows it)"
        )
        .is_some()
    );
    // Under preserve, the index must send shared_add and twice<int> where
    // it did (c.obj and b.obj), though neither has side effects.
    let r = verify_with(&lib, &ours, Pull::Preserve);
    fails(
        &r,
        &["symbols the index sends to another member (--pull=preserve)"],
    );
    let f = r
        .finding(
            crate::report::Severity::Failure,
            "symbols the index sends to another member (--pull=preserve)",
        )
        .unwrap();
    assert_eq!(f.count, 2);
}

#[test]
fn synthesized_members_may_come_first_or_last() {
    let lib = fixture("verify.lib");
    let mut m = folded_with_aliases(alias_default(Machine::AMD64));
    fails(
        &verify_with(&lib, &archive(&m, Some(engine_index(&m))), Pull::Preserve),
        &[],
    );
    let s = m.remove(0);
    m.push(s);
    let s = m.remove(0);
    m.push(s);
    fails(
        &verify_with(&lib, &archive(&m, Some(engine_index(&m))), Pull::Preserve),
        &[],
    );
}

#[test]
fn moving_a_definer_with_side_effects_fails_preserve() {
    // An original whose first definer of shared_add is a.obj, which has a
    // dynamic initializer.
    let mut m = members();
    let a = find(&m, b"a.obj");
    let x = m.remove(a);
    let first = find(&m, b"c.obj");
    m.insert(first, x);
    let original = archive(&m, None);
    let mut f = m.clone();
    let b = find(&f, b"b.obj");
    let s = synthesized(&f[b].1, &[SHARED_ADD], false, ANCHOR);
    for name in [&b"a.obj"[..], b"b.obj", b"c.obj"] {
        let i = find(&f, name);
        f[i].1 = without(&f[i].1, &[SHARED_ADD], false, Some(ANCHOR));
    }
    f.insert(0, (b"turbolib-0.obj".to_vec(), s));
    let ours = archive(&f, None);
    fails(&verify_with(&original, &ours, Pull::Relaxed), &[]);
    let r = verify_with(&original, &ours, Pull::Preserve);
    fails(
        &r,
        &["symbols the index sends to another member (--pull=preserve)"],
    );
}

/// The weak-external technique's renamed copies and `NOLIBRARY` weak
/// externals aren't turbolib's form.
#[test]
fn the_weak_external_technique_fails() {
    let lib = fixture("verify.lib");
    let ours = archive(&folded_with_weak_externals(), None);
    let r = verify_with(&lib, &ours, Pull::Preserve);
    fails(
        &r,
        &[
            "moved symbols left weak externals that aren't aliases",
            "symbols defined that the original doesn't define",
        ],
    );
}

#[test]
fn a_changed_copy_is_caught() {
    let lib = fixture("verify.lib");
    let mut m = folded();
    let s = m.len() - 1;
    let mut o = Object::parse(&m[s].1).unwrap().into_owned();
    let text = o
        .sections
        .iter_mut()
        .find(|s| s.name.as_bytes().starts_with(b".text"))
        .unwrap();
    let mut bytes = text.bytes().to_vec();
    bytes[0] ^= 0xFF;
    text.data = turbonop_coff_object::SectionData::Bytes(Cow::Owned(bytes));
    m[s].1 = o.write().unwrap();
    let r = verify_with(&lib, &archive(&m, None), Pull::Relaxed);
    fails(
        &r,
        &[
            "moved COMDATs that no synthesized member holds (in their environment)",
            "synthesized COMDATs that match no original copy (in their environment)",
            "synthesized members' COMDATs a member anchoring them didn't have",
        ],
    );
}

#[test]
fn a_missing_anchor_reference_is_caught() {
    let lib = fixture("verify.lib");
    let mut m = folded();
    let a = find(&m, b"a.obj");
    let orig = members();
    m[a].1 = without(&orig[a].1, &[SHARED_ADD, TWICE], false, None);
    let r = verify_with(&lib, &archive(&m, None), Pull::Relaxed);
    fails(
        &r,
        &["moved COMDATs whose synthesized member the original member doesn't anchor"],
    );
}

#[test]
fn moving_a_strong_definition_is_caught() {
    let lib = fixture("verify.lib");
    let mut m = members();
    let b = find(&m, b"b.obj");
    let compute: &[u8] = b"?compute@@YAHXZ";
    let s = synthesized(&m[b].1, &[compute], false, ANCHOR);
    m[b].1 = without(&m[b].1, &[compute], false, Some(ANCHOR));
    m.push((b"turbolib-0.obj".to_vec(), s));
    let r = verify_with(&lib, &archive(&m, None), Pull::Relaxed);
    fails(
        &r,
        &[
            "strong (NODUPLICATES) COMDATs moved",
            "definitions that left an original member without their COMDAT moving",
        ],
    );
}

#[test]
fn a_copy_in_two_synthesized_members_is_caught() {
    let lib = fixture("verify.lib");
    let mut m = folded();
    let b = find(&m, b"b.obj");
    let orig = members();
    let again = synthesized(&orig[b].1, &[TWICE], false, b"__turbolib$anchor$1");
    m.push((b"turbolib-1.obj".to_vec(), again));
    let r = verify_with(&lib, &archive(&m, None), Pull::Relaxed);
    fails(&r, &["COMDATs held by more than one synthesized member"]);
}

#[test]
fn another_selection_is_caught() {
    let lib = fixture("verify.lib");
    let mut m = folded();
    let s = m.len() - 1;
    let mut o = Object::parse(&m[s].1).unwrap().into_owned();
    for d in o
        .symbols
        .iter_mut()
        .filter_map(|s| s.section_definition_mut())
    {
        if d.selection == turbonop_coff::ComdatSelection::ANY {
            d.selection = turbonop_coff::ComdatSelection::LARGEST;
        }
    }
    m[s].1 = o.write().unwrap();
    let r = verify_with(&lib, &archive(&m, None), Pull::Relaxed);
    fails(
        &r,
        &[
            "moved COMDATs that no synthesized member holds (in their environment)",
            "symbols no longer defined with their kind",
            "synthesized COMDATs that match no original copy (in their environment)",
            "synthesized members' COMDATs a member anchoring them didn't have",
        ],
    );
}

#[test]
fn a_changed_import_object_is_caught() {
    let lib = fixture("verify.lib");
    let mut m = members();
    let i = m
        .iter()
        .position(|(_, d)| matches!(member::read(d), Body::Import(_)))
        .unwrap();
    let last = m[i].1.len() - 2;
    m[i].1[last] ^= 0x20;
    let r = verify_with(&lib, &archive(&m, None), Pull::Preserve);
    assert!(r.failed("passed-through members changed"), "{}", r.text());
}

#[test]
fn a_wrong_or_incomplete_index_is_caught() {
    let lib = fixture("verify.lib");
    let m = members();
    let c = find(&m, b"c.obj");
    let b = find(&m, b"b.obj");
    // shared_add sent to b.obj rather than c.obj (its first definer), and
    // compute left out.
    let mut index: Vec<(Vec<u8>, usize)> = first_definers(&m)
        .into_iter()
        .filter(|(n, _)| n != b"?compute@@YAHXZ")
        .map(|(n, i)| {
            if n == SHARED_ADD {
                assert_eq!(i, c);
                (n, b)
            } else {
                (n, i)
            }
        })
        .collect();
    index.push((b"?gl_value@@YAHH@Z".to_vec(), find(&m, b"gl.obj")));
    let r = verify_with(&lib, &archive(&m, Some(index)), Pull::Relaxed);
    fails(
        &r,
        &[
            "rewritten definitions missing from the index",
            "rewritten index entries naming a member other than the first definer",
        ],
    );
}

#[test]
fn members_out_of_order_missing_or_added_are_caught() {
    let lib = fixture("verify.lib");
    let mut m = members();
    let (a, b) = (find(&m, b"a.obj"), find(&m, b"b.obj"));
    m.swap(a, b);
    let r = verify_with(&lib, &archive(&m, None), Pull::Relaxed);
    assert!(r.failed("original members out of order"), "{}", r.text());

    let mut m = members();
    let gl = find(&m, b"gl.obj");
    let extra = m[gl].1.clone();
    m.push((b"extra.obj".to_vec(), extra));
    m.remove(gl);
    let r = verify_with(&lib, &archive(&m, None), Pull::Relaxed);
    assert!(r.failed("original members missing"), "{}", r.text());
    assert!(
        r.failed("added members that aren't synthesized (no anchor)"),
        "{}",
        r.text()
    );
}

#[test]
fn a_lost_side_table_entry_is_caught() {
    let lib = fixture("verify.lib");
    // The vftables' units carry .gfids$y entries; moving Square's keeps
    // them, and dropping the synthesized copy's table loses them.
    let mut m = members();
    let b = find(&m, b"b.obj");
    let vftable: &[u8] = b"??_7Square@@6B@";
    let s = synthesized(&m[b].1, &[vftable], false, ANCHOR);
    m[b].1 = without(&m[b].1, &[vftable], false, Some(ANCHOR));
    m.push((b"turbolib-0.obj".to_vec(), s));
    let r = verify_with(&lib, &archive(&m, None), Pull::Relaxed);
    fails(&r, &[]);
    let s = m.len() - 1;
    let mut o = Object::parse(&m[s].1).unwrap().into_owned();
    o.remove_sections(|_, x| x.name == b".gfids$y").unwrap();
    m[s].1 = o.write().unwrap();
    let r = verify_with(&lib, &archive(&m, None), Pull::Relaxed);
    assert!(
        r.failed(
            "side-table entries neither in their member nor in a synthesized member it anchors"
        ),
        "{}",
        r.text()
    );
}

#[test]
fn changes_to_an_original_members_other_parts_are_caught() {
    let lib = fixture("verify.lib");
    let mut m = members();
    let a = find(&m, b"a.obj");
    let mut o = Object::parse(&m[a].1).unwrap().into_owned();
    o.push_symbol(Symbol::new(
        &b"surprise"[..],
        0,
        SectionNumber::Undefined,
        0,
        StorageClass::EXTERNAL,
    ));
    let drectve = o
        .sections
        .iter_mut()
        .find(|s| s.name == b".drectve")
        .unwrap();
    drectve.data =
        turbonop_coff_object::SectionData::Bytes(Cow::Owned(b"/DEFAULTLIB:other ".to_vec()));
    let data = o
        .sections
        .iter_mut()
        .find(|s| {
            (s.name == b".bss" || s.name == b".data")
                && s.characteristics & turbonop_coff::section_characteristics::LNK_COMDAT == 0
        })
        .unwrap();
    data.characteristics ^= 0x0040_0000;
    m[a].1 = o.write().unwrap();
    let r = verify_with(&lib, &archive(&m, None), Pull::Relaxed);
    fails(
        &r,
        &[
            "original members whose directives changed",
            "original members whose sections outside COMDATs changed",
            "undefined references added to original members (not moved symbols or anchors)",
        ],
    );
}

#[test]
fn a_weak_external_of_the_wrong_form_is_caught() {
    let lib = fixture("verify.lib");
    let mut m = folded_with_aliases(alias_default(Machine::AMD64));
    let a = find(&m, b"a.obj");
    let mut o = Object::parse(&m[a].1).unwrap().into_owned();
    for s in &mut o.symbols {
        if let Aux::WeakExternal(w) = &mut s.aux {
            w.search = weak_search::LIBRARY;
        }
    }
    m[a].1 = o.write().unwrap();
    let r = verify_with(&lib, &archive(&m, Some(engine_index(&m))), Pull::Preserve);
    fails(
        &r,
        &["moved symbols left weak externals that aren't aliases"],
    );
}

#[test]
fn not_archives_are_errors() {
    assert!(super::verify(b"nope", b"nope", &Options::default()).is_err());
}

/// `data` without the units of `leaders`, each leader left an alias weak
/// external whose default is `default` (and a plain undefined record after
/// it), and with an undefined reference to `anchor`: the engine's
/// rewriting.
fn aliased(data: &[u8], leaders: &[&[u8]], default: &[u8], anchor: &[u8]) -> Vec<u8> {
    let mut o = Object::parse(&without(data, leaders, false, Some(anchor)))
        .unwrap()
        .into_owned();
    let before = o.symbol_table_indices();
    let tag = o.push_symbol(Symbol::new(
        default.to_vec(),
        0,
        SectionNumber::Undefined,
        0,
        StorageClass::EXTERNAL,
    ));
    for l in leaders {
        let s = o.symbols.iter_mut().find(|s| s.name == *l).unwrap();
        s.storage_class = StorageClass::WEAK_EXTERNAL;
        s.aux = Aux::WeakExternal(turbonop_coff_object::WeakExternal {
            tag,
            search: weak_search::ALIAS,
        });
        // And a plain undefined record after it, as the engine writes.
        o.push_symbol(Symbol::new(
            l.to_vec(),
            0,
            SectionNumber::Undefined,
            0x20,
            StorageClass::EXTERNAL,
        ));
    }
    renumber_tables(&mut o, &before, None);
    o.write().unwrap()
}

/// `data` with `__turbolib$alias` defined, as every synthesized member of a
/// library an earlier turbolib folded has.
fn with_legacy_alias_default(data: &[u8]) -> Vec<u8> {
    let mut o = Object::parse(data).unwrap().into_owned();
    o.push_symbol(Symbol::new(
        LEGACY_ALIAS_DEFAULT.to_vec(),
        0,
        SectionNumber::Absolute,
        0,
        StorageClass::EXTERNAL,
    ));
    o.write().unwrap()
}

/// The index the engine writes under `--pull=preserve`: each name sent to
/// the first member that defines it or has it as an alias, a synthesized
/// member (named `turbolib-*`) listed for its anchors alone.
fn engine_index(members: &[(Vec<u8>, Vec<u8>)]) -> Vec<(Vec<u8>, usize)> {
    let mut seen = std::collections::HashSet::new();
    let mut out = Vec::new();
    for (i, (name, data)) in members.iter().enumerate() {
        let names: Vec<Vec<u8>> = match member::read(data) {
            Body::Coff(c) => c
                .definitions
                .iter()
                .map(|d| d.name.to_vec())
                .filter(|n| !name.starts_with(b"turbolib-") || n.starts_with(b"__turbolib$anchor$"))
                .chain(
                    c.weak
                        .iter()
                        .filter(|w| w.search == weak_search::ALIAS)
                        .map(|w| w.name.to_vec()),
                )
                .collect(),
            Body::Import(n) => n.iter().map(|n| n.to_vec()).collect(),
            _ => Vec::new(),
        };
        for n in names {
            if seen.insert(n.clone()) {
                out.push((n, i));
            }
        }
    }
    if let Some(gl) = members.iter().position(|(n, _)| n == b"gl.obj") {
        out.push((b"?gl_value@@YAHH@Z".to_vec(), gl));
    }
    out
}

/// The engine's fold: `shared_add` out of a.obj, b.obj, and c.obj into one
/// synthesized member, and `twice<int>` out of a.obj and b.obj into
/// another, first in the archive, each leader left an alias of `default`.
fn folded_with_aliases(default: &[u8]) -> Vec<(Vec<u8>, Vec<u8>)> {
    folded_with_aliases_of(members(), default)
}

/// [`folded_with_aliases`] of the fixture's members `m`, in their order.
fn folded_with_aliases_of(
    mut m: Vec<(Vec<u8>, Vec<u8>)>,
    default: &[u8],
) -> Vec<(Vec<u8>, Vec<u8>)> {
    let b = find(&m, b"b.obj");
    let c = find(&m, b"c.obj");
    let mut s = synthesized(&m[b].1, &[SHARED_ADD], false, ANCHOR);
    let mut t = synthesized(&m[b].1, &[TWICE], false, ANCHOR_AB);
    if default == LEGACY_ALIAS_DEFAULT {
        s = with_legacy_alias_default(&s);
        t = with_legacy_alias_default(&t);
    }
    for name in [&b"a.obj"[..], b"b.obj"] {
        let i = find(&m, name);
        m[i].1 = anchoring(
            &aliased(&m[i].1, &[SHARED_ADD, TWICE], default, ANCHOR),
            ANCHOR_AB,
        );
    }
    m[c].1 = aliased(&m[c].1, &[SHARED_ADD], default, ANCHOR);
    m.insert(0, (b"turbolib-ab.obj".to_vec(), t));
    m.insert(0, (b"turbolib-0.obj".to_vec(), s));
    m
}

/// `data` as the engine writes a member of a library folded before: each
/// external record of `__turbolib$alias` an undefined `__ImageBase`.
fn renewed(data: &[u8]) -> Vec<u8> {
    let Ok(o) = Object::parse(data) else {
        return data.to_vec(); // (an import object)
    };
    let mut o = o.into_owned();
    for s in &mut o.symbols {
        if s.is_external() && s.name == LEGACY_ALIAS_DEFAULT {
            s.name = alias_default(Machine::AMD64).to_vec().into();
            s.section = SectionNumber::Undefined;
        }
    }
    o.write().unwrap()
}

#[test]
fn the_alias_default_is_the_engines() {
    for machine in [
        Machine::I386,
        Machine::AMD64,
        Machine::ARM64,
        Machine::ARM64EC,
        Machine::ARMNT,
    ] {
        assert_eq!(
            alias_default(machine),
            turbonop_fold::coff::rewrite::alias_default(machine)
        );
    }
    assert_eq!(alias_default(Machine::I386), b"___ImageBase");
    assert_eq!(alias_default(Machine::AMD64), b"__ImageBase");
    assert_eq!(
        LEGACY_ALIAS_DEFAULT,
        turbonop_fold::coff::rewrite::LEGACY_ALIAS_DEFAULT
    );
}

/// A first definer with side effects (a.obj, with a dynamic initializer,
/// first): its names fold as any other's under preserve, as aliases, and
/// the index sends each where the original's did.
#[test]
fn the_engines_alias_fold_of_a_definer_with_side_effects_passes_preserve() {
    let mut m = members();
    let a = find(&m, b"a.obj");
    let x = m.remove(a);
    let first = find(&m, b"c.obj");
    m.insert(first, x);
    let original = archive(&m, None);
    let f = folded_with_aliases_of(m, alias_default(Machine::AMD64));
    let r = verify_with(
        &original,
        &archive(&f, Some(engine_index(&f))),
        Pull::Preserve,
    );
    fails(&r, &[]);
    assert_eq!(r.checked_count("COMDATs moved out of original members"), 5);
    assert!(
        r.findings()
            .all(|(s, _, _)| s != crate::report::Severity::Expected),
        "{}",
        r.text()
    );
}

#[test]
fn the_engines_alias_fold_passes_preserve_exactly() {
    let lib = fixture("verify.lib");
    let m = folded_with_aliases(alias_default(Machine::AMD64));
    let r = verify_with(&lib, &archive(&m, Some(engine_index(&m))), Pull::Preserve);
    fails(&r, &[]);
    assert_eq!(r.checked_count("COMDATs moved out of original members"), 5);
    // The index sends every name where the original's did.
    assert!(
        r.findings()
            .all(|(s, _, _)| s != crate::report::Severity::Expected),
        "{}",
        r.text()
    );
}

/// A library an earlier turbolib folded, with its synthesized member's
/// absolute `__turbolib$alias`, passes as it is, and so does it in the new
/// form (each record of the old default an undefined `__ImageBase`, as the
/// engine writes it folding the library again). (Against a folded library
/// as the original, `apps/turbolib`'s tests.)
#[test]
fn the_old_form_and_its_renewal_pass() {
    let lib = fixture("verify.lib");
    let old = folded_with_aliases(LEGACY_ALIAS_DEFAULT);
    let old_lib = archive(&old, Some(engine_index(&old)));
    let r = verify_with(&lib, &old_lib, Pull::Preserve);
    fails(&r, &[]);
    assert_eq!(r.checked_count("COMDATs moved out of original members"), 5);
    let new: Vec<(Vec<u8>, Vec<u8>)> = old.iter().map(|(n, d)| (n.clone(), renewed(d))).collect();
    let new_lib = archive(&new, Some(engine_index(&new)));
    let r = verify_with(&lib, &new_lib, Pull::Preserve);
    fails(&r, &[]);
    assert_eq!(r.checked_count("COMDATs moved out of original members"), 5);
}

/// Members with aliases of the old default beside members with aliases of
/// the new: link.exe's LNK1227 for a name with both.
#[test]
fn aliases_of_both_defaults_are_caught() {
    let lib = fixture("verify.lib");
    let mut m = folded_with_aliases(alias_default(Machine::AMD64));
    let c = find(&m, b"c.obj");
    let orig = members();
    let c0 = find(&orig, b"c.obj");
    m[c].1 = aliased(&orig[c0].1, &[SHARED_ADD], LEGACY_ALIAS_DEFAULT, ANCHOR);
    let r = verify_with(&lib, &archive(&m, Some(engine_index(&m))), Pull::Preserve);
    fails(
        &r,
        &["aliases of both defaults, __turbolib$alias and __ImageBase (LNK1227)"],
    );
}

#[test]
fn an_alias_with_another_default_is_caught() {
    let lib = fixture("verify.lib");
    let m = folded_with_aliases(b"__turbolib$other");
    let r = verify_with(&lib, &archive(&m, Some(engine_index(&m))), Pull::Preserve);
    fails(
        &r,
        &["alias weak externals whose default isn't __ImageBase (or the old __turbolib$alias)"],
    );
}

#[test]
fn an_alias_no_anchored_member_defines_is_caught() {
    let lib = fixture("verify.lib");
    let mut m = folded_with_aliases(alias_default(Machine::AMD64));
    // a.obj keeps its aliases but anchors no member that defines them.
    let a = find(&m, b"a.obj");
    let orig = members();
    let a0 = find(&orig, b"a.obj");
    m[a].1 = aliased(
        &orig[a0].1,
        &[SHARED_ADD, TWICE],
        alias_default(Machine::AMD64),
        b"__turbolib$anchor$9",
    );
    let r = verify_with(&lib, &archive(&m, Some(engine_index(&m))), Pull::Preserve);
    assert!(
        r.failed("aliases of moved symbols that no anchored synthesized member defines"),
        "{}",
        r.text()
    );
}

#[path = "library_links_tests.rs"]
mod links;

/// A `.retplne` record is an entry (what its section is, and its branches),
/// not bytes that must stay the same: a record whose branches changed is
/// caught, and the same library passes.
#[test]
fn a_changed_retpoline_record_is_caught() {
    let read = |name: &str| {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../../testdata/coff/tables")
            .join(name);
        std::fs::read(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()))
    };
    let members = vec![
        (b"one.obj".to_vec(), read("msvc-x64-retpoline-one.obj")),
        (b"two.obj".to_vec(), read("msvc-x64-retpoline-two.obj")),
    ];
    let original = archive(&members, None);
    let same = verify_with(&original, &original, Pull::Preserve);
    fails(&same, &[]);
    let Body::Coff(c) = member::read(&members[0].1) else {
        panic!("one.obj isn't read as an object");
    };
    assert!(
        c.side.iter().any(|(t, _)| &**t == member::RETPOLINE_TABLE),
        "{:?}",
        c.side
    );
    // The first record's first branch's offset, one byte later.
    let mut changed = members.clone();
    let data = &mut changed[0].1;
    let magic = data
        .windows(12)
        .position(|w| w == b"RetpolineV1\0")
        .expect("one.obj has a .retplne");
    data[magic + 12 + 8 + 4] ^= 1;
    let r = verify_with(&original, &archive(&changed, None), Pull::Preserve);
    fails(
        &r,
        &["side-table entries neither in their member nor in a synthesized member it anchors"],
    );
}

/// The original read member by member with its index as names and member
/// positions (`read_unlaid`, for a library too large to lay out) checks
/// as the same library read as an archive does: the same report, against
/// a correct fold and broken ones, in both modes.
#[test]
fn an_original_never_laid_out_checks_as_its_archive_does() {
    let lib = fixture("verify.lib");
    let a = Archive::parse(&lib).unwrap();
    let files: Vec<_> = a.files().collect();
    let position: std::collections::HashMap<u64, usize> = files
        .iter()
        .enumerate()
        .map(|(i, m)| (m.header_offset, i))
        .collect();
    let index = index::read(&a);
    let entries: Vec<(&[u8], usize)> = index
        .first
        .iter()
        .map(|&(n, o)| (n, position[&o]))
        .collect();
    let mut broken = folded();
    let s = broken.len() - 1;
    let half = broken[s].1.len() / 2;
    broken[s].1.truncate(half);
    for rewritten in [
        lib.clone(),
        archive(&folded(), None),
        archive(&broken, None),
    ] {
        for pull in [Pull::Preserve, Pull::Relaxed] {
            let options = Options {
                pull,
                ..Options::default()
            };
            let members = files
                .iter()
                .map(|m| (Cow::Borrowed(&m.name[..]), m.data))
                .collect();
            let o = read_unlaid(members, entries.clone(), index.ec, &options);
            let r = read_rewritten(&rewritten, &options).unwrap();
            let unlaid = compare(&o, &r, &options);
            let whole = super::verify(&lib, &rewritten, &options).unwrap();
            assert_eq!(unlaid.text(), whole.text());
        }
    }
}

// ---- Declared sections (`--sections`).

/// `testdata/coff`'s objects.obj and objects-big.obj (one source, both
/// formats), each with a non-COMDAT `.mydata` and, on the unit of the
/// first name the two fold, an associative `.mymeta$x` that points at it;
/// and the engine's fold of the two with `declared`: the original and the
/// folded library.
fn declared_fold(declared: &str) -> (Vec<u8>, Vec<u8>) {
    use turbonop_coff_object::{File, Name, Section, SectionData, SectionDefinition};
    let coff = |name: &str| {
        std::fs::read(
            std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("../../../testdata/coff")
                .join(name),
        )
        .unwrap()
    };
    let with = |data: &[u8], leader: &[u8]| -> Vec<u8> {
        let File::Object(o) = File::parse(data).unwrap() else {
            panic!("not an object")
        };
        let mut o = o.into_owned();
        o.push_section(Section::new(
            Name::new(b".mydata".to_vec()),
            0x4030_0040,
            SectionData::Bytes(Cow::Owned(vec![1; 8])),
        ));
        let target = o
            .symbols
            .iter()
            .position(|s| s.name.as_bytes() == leader && s.section.id().is_some())
            .unwrap();
        let text = o.symbols[target].section.id().unwrap();
        let mut s = Section::new(
            Name::new(b".mymeta$x".to_vec()),
            0x4030_1040,
            SectionData::Bytes(Cow::Owned(vec![2; 8])),
        );
        s.relocations.push(turbonop_coff_object::Relocation {
            offset: 0,
            symbol: SymbolId(target as u32),
            kind: 1,
        });
        let id = o.push_section(s);
        let mut ss = Symbol::new(
            Name::new(b".mymeta$x".to_vec()),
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
        o.sync_section_definitions();
        o.write().unwrap()
    };
    let (a, b) = (coff("objects.obj"), coff("objects-big.obj"));
    // A name both define in a unit that folds: a vftable, `??_7`.
    let leader: Vec<u8> = match member::read(&a) {
        Body::Coff(c) => c
            .units
            .iter()
            .map(|u| u.leader.to_vec())
            .find(|l| l.starts_with(b"??_7"))
            .unwrap(),
        _ => panic!("not COFF"),
    };
    let members = vec![
        (b"a.obj".to_vec(), with(&a, &leader)),
        (b"b.obj".to_vec(), with(&b, &leader)),
    ];
    let d = turbonop_fold::sections::parse(declared).unwrap();
    let inputs: Vec<turbonop_fold::Input<'_>> = members
        .iter()
        .map(|(n, d)| turbonop_fold::Input { name: n, data: d })
        .collect();
    let out = turbonop_fold::coff::rewrite::rewrite(
        &inputs,
        // (Relaxed: with two members, preserve's aliases keep the first
        // definer's copies, and nothing would fold.)
        turbonop_fold::Options {
            pull: turbonop_fold::Pull::Relaxed,
            min_saving: 0,
            sections: turbonop_fold::Sections::new(&d),
            ..turbonop_fold::Options::DEFAULT
        },
    );
    assert!(out.report.groups > 0, "{:?}", out.report);
    let folded: Vec<(Vec<u8>, Vec<u8>)> = out
        .members
        .iter()
        .map(|m| (m.name.to_vec(), m.file().into_owned()))
        .collect();
    // Moved with its unit.
    assert!(
        folded
            .iter()
            .any(|(n, d)| n.starts_with(b"turbolib") && d.windows(9).any(|w| w == b".mymeta$x"))
    );
    (
        archive(&members, None),
        archive(&folded, Some(engine_index(&folded))),
    )
}

#[test]
fn declared_sections_are_checked_as_folding_took_them() {
    let declared = ".mydata:data,.mymeta$*:data";
    let (original, folded) = declared_fold(declared);
    let check = |sections: &str| {
        let d = turbonop_fold::sections::parse(sections).unwrap();
        super::verify(
            &original,
            &folded,
            &Options {
                pull: Pull::Relaxed,
                sections: turbonop_fold::Sections::new(&d),
                ..Options::default()
            },
        )
        .unwrap()
    };
    fails(&check(declared), &[]);
    fails(&check(".my*:data"), &[]);
    // Told nothing of them, the check finds COMDATs moved out of members
    // folding would have passed through.
    fails(
        &verify_with(&original, &folded, Pull::Relaxed),
        &[
            "COMDATs moved from members with sections of unknown kinds (not declared with sections=)",
        ],
    );
    fails(
        &check(".mymeta$*:data"),
        &[
            "COMDATs moved from members with sections of unknown kinds (not declared with sections=)",
        ],
    );
    // Told the moved section holds initializers, it finds an entry that
    // left its object's place in the order.
    fails(
        &check(".mydata:data,.mymeta$*:initializers"),
        &["COMDATs holding initializers moved (.CRT$X*, or sections declared initializers)"],
    );
    // A non-COMDAT section declared initializers is a side effect.
    let d = turbonop_fold::sections::parse(".mydata:initializers").unwrap();
    let reading = member::Reading {
        structural: false,
        contents: true,
        sections: turbonop_fold::Sections::new(&d),
        largest_as_any: false,
    };
    let a = Archive::parse(&original).unwrap();
    let first = a.files().next().unwrap();
    let side = |r| match member::read_as(first.data, r) {
        Body::Coff(c) => c.side_effects,
        _ => panic!("not COFF"),
    };
    assert!(side(reading));
    assert!(!side(member::Reading {
        sections: turbonop_fold::Sections::NONE,
        ..reading
    }));
}

/// `lib.exe`'s and `llvm-lib`'s libraries of clang-cl objects whose `??_E`
/// is an alias in three members (testdata/turbolib/defaults): `lib.exe`
/// sends it to the last of them, `llvm-lib` to the first, and each library
/// verifies against itself.
#[test]
fn aliases_in_several_members_verify_against_themselves() {
    for name in [
        "defaults/coff/lib-aliases.lib",
        "defaults/coff/lib-aliases-again.lib",
        "defaults/coff/llvm-lib-aliases.lib",
    ] {
        let lib = fixture(name);
        let r = verify_with(&lib, &lib, Pull::Preserve);
        fails(&r, &[]);
    }
}

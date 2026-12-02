//! What incremental links need of a compact library (see the plan's
//! "Incremental linking"): link.exe's incremental links find a library
//! member again by its name, and read it again only when its COFF header's
//! stamp changed. So the members turbolib makes keep their names from one
//! build of the library to the next, and every member's stamp changes when
//! what it holds does, and only then: not when the shared types are merely
//! numbered otherwise.

use super::debug::tests::{fixture, inputs};
use super::precomp::tests::{FOLD_LIBRARY, LIBRARY};
use super::{Options, Output, OutputMember, Precomp, gathered as rewrite};
use crate::Input;

/// A member's COFF header stamp (a regular object's, or a big-obj's).
fn stamp(m: &OutputMember<'_>) -> u32 {
    let b = m.file();
    let at = if b[0..2] == [0, 0] && b[2..4] == [0xFF, 0xFF] {
        8
    } else {
        4
    };
    u32::from_le_bytes(b[at..at + 4].try_into().unwrap())
}

fn input_stamp(data: &[u8]) -> u32 {
    u32::from_le_bytes(data[4..8].try_into().unwrap())
}

fn named<'o, 'a>(out: &'o Output<'a>, name: &str) -> &'o OutputMember<'a> {
    out.members
        .iter()
        .find(|m| &*m.name == name.as_bytes())
        .unwrap_or_else(|| panic!("{name} not in the output"))
}

fn synthesized(out: &Output<'_>) -> Vec<String> {
    out.members
        .iter()
        .filter(|m| m.synthesized)
        .map(|m| String::from_utf8_lossy(&m.name).into_owned())
        .collect()
}

const NAMES: [&str; 3] = ["a.obj", "b.obj", "c.obj"];

/// Library `a.obj b.obj c.obj` made of these fixtures.
fn library(fixtures: [&str; 3]) -> Vec<Vec<u8>> {
    fixtures.iter().map(|f| fixture(f)).collect()
}

fn run<'a>(names: &'a [&str], datas: &'a [Vec<u8>], options: Options<'a>) -> Output<'a> {
    let i: Vec<Input<'a>> = inputs(names, datas);
    rewrite(&i, options)
}

/// One member edited (c.obj's contents another fixture's): the
/// precompiled-types member and its PCH symbol keep their names, though
/// their records (and so the signature and the stamp) change; a library
/// whose members are named otherwise gets other names.
#[test]
fn the_types_members_name_comes_from_the_library_not_its_records() {
    let before = library(["msvc-a.obj", "msvc-b.obj", "msvc-c.obj"]);
    let after = library(["msvc-a.obj", "msvc-b.obj", "msvc-a.obj"]);
    let x = run(&NAMES, &before, LIBRARY);
    let y = run(&NAMES, &after, LIBRARY);
    let types = |o: &Output<'_>| -> Vec<String> {
        synthesized(o)
            .into_iter()
            .filter(|n| n.starts_with("turbolib-types-"))
            .collect()
    };
    let (tx, ty) = (types(&x), types(&y));
    assert_eq!(tx.len(), 1, "{tx:?}");
    assert_eq!(tx, ty, "the same name after the edit");
    let (mx, my) = (named(&x, &tx[0]), named(&y, &ty[0]));
    assert_ne!(mx.file(), my.file(), "other records");
    assert_ne!(stamp(mx), stamp(my), "a stamp of its records");
    assert_ne!(stamp(mx), 0);
    // The PCH symbol, which every user refers to, too.
    let symbol = |m: &OutputMember<'_>| -> Vec<u8> {
        let f = m.file();
        let o = super::debug::tests::object(&f);
        o.symbols
            .iter()
            .find(|s| {
                s.name
                    .as_bytes()
                    .starts_with(super::precomp::PCH_SYMBOL_PREFIX)
            })
            .map(|s| s.name.as_bytes().to_vec())
            .expect("a PCH symbol")
    };
    assert_eq!(symbol(mx), symbol(my));
    // Another library (its members named otherwise): other names.
    let other = ["d.obj", "e.obj", "f.obj"];
    let z = run(&other, &before, LIBRARY);
    let tz = types(&z);
    assert_eq!(tz.len(), 1);
    assert_ne!(tz, tx, "another library's member is named otherwise");
}

/// Members that only share types keep their stamps, though their bytes
/// change whenever the shared set does (an edit of another member).
#[test]
fn renumbered_types_leave_stamps_as_they_were() {
    let before = library(["msvc-a.obj", "msvc-b.obj", "msvc-c.obj"]);
    let after = library(["msvc-a.obj", "msvc-b.obj", "msvc-a.obj"]);
    let x = run(&NAMES, &before, LIBRARY);
    let y = run(&NAMES, &after, LIBRARY);
    let mut renumbered = 0;
    for name in ["a.obj", "b.obj"] {
        let (mx, my) = (named(&x, name), named(&y, name));
        let original = input_stamp(&before[NAMES.iter().position(|n| *n == name).unwrap()]);
        assert_eq!(stamp(mx), original, "{name}: its own stamp");
        assert_eq!(stamp(my), original, "{name}: its own stamp after the edit");
        renumbered += usize::from(mx.file() != my.file());
    }
    assert!(renumbered > 0, "the edit renumbered a member's types");
}

/// Folding: a member that gives up copies gets a stamp of its own (not its
/// input's, never 0, the same every time), and a synthesized member's stamp
/// is that of its build without the shared types, so the shared types'
/// numbering never changes it.
#[test]
fn stamps_of_folded_libraries() {
    let datas = library(["msvc-a.obj", "msvc-b.obj", "msvc-c.obj"]);
    let shared = run(&NAMES, &datas, FOLD_LIBRARY);
    let again = run(&NAMES, &datas, FOLD_LIBRARY);
    let alone = run(
        &NAMES,
        &datas,
        Options {
            precomp: Precomp::None,
            ..FOLD_LIBRARY
        },
    );
    let mut givers = 0;
    for (k, name) in NAMES.iter().enumerate() {
        let m = named(&shared, name);
        assert_eq!(
            stamp(m),
            stamp(named(&again, name)),
            "{name}: deterministic"
        );
        if stamp(m) != input_stamp(&datas[k]) {
            givers += 1;
            assert_ne!(stamp(m), 0);
            // Folding alone gives the member the same stamp: what it gave
            // up is the same, whatever its types' numbering.
            assert_eq!(stamp(m), stamp(named(&alone, name)), "{name}");
        }
    }
    assert!(givers > 0, "members gave up copies");
    let folded: Vec<String> = synthesized(&shared)
        .into_iter()
        .filter(|n| !n.starts_with("turbolib-types-"))
        .collect();
    assert!(!folded.is_empty());
    for name in &folded {
        let m = named(&shared, name);
        let plain = named(&alone, name);
        assert_ne!(stamp(m), 0);
        assert_eq!(
            stamp(m),
            stamp(plain),
            "{name}: its stamp is its plan-free build's"
        );
        assert_eq!(stamp(m), stamp(named(&again, name)));
    }
}

/// A synthesized member's name and anchor come from the library and the
/// members it is for: not from what it holds, nor from the members made
/// before it.
#[test]
fn anchors_come_from_the_givers() {
    use super::{Synth, anchor_name};
    let i = [
        Input {
            name: b"a.obj",
            data: b"",
        },
        Input {
            name: b"b.obj",
            data: b"",
        },
        Input {
            name: b"c.obj",
            data: b"",
        },
    ];
    let synth = |givers: Vec<usize>, units: Vec<(usize, usize)>| Synth {
        environment: 7,
        debug: 0,
        givers,
        units,
        copies: Vec::new(),
    };
    let one = anchor_name(1, 0, &synth(vec![0, 1], vec![(0, 0)]), &i);
    assert_eq!(
        one,
        anchor_name(1, 0, &synth(vec![0, 1], vec![(0, 3), (1, 2)]), &i),
        "not from what it holds"
    );
    assert_ne!(one, anchor_name(1, 0, &synth(vec![0, 2], vec![(0, 0)]), &i));
    assert_ne!(one, anchor_name(2, 0, &synth(vec![0, 1], vec![(0, 0)]), &i));
    assert_ne!(one, anchor_name(1, 1, &synth(vec![0, 1], vec![(0, 0)]), &i));
    assert!(one.starts_with(b"__turbolib$anchor$") && one.len() == 18 + 32);
}

/// A giver's stamp: from its input and what it gave up.
#[test]
fn giver_stamps() {
    use super::giver_stamp;
    let a = Input {
        name: b"a.obj",
        data: b"one",
    };
    let b = Input {
        name: b"a.obj",
        data: b"two",
    };
    let refs: [&[u8]; 2] = [b"x", b"y"];
    let s = giver_stamp(&a, &[1, 2], &refs, false);
    assert_ne!(s, 0);
    assert_eq!(
        s,
        giver_stamp(&a, &[2, 1], &[b"y", b"x"], false),
        "sets, not orders"
    );
    assert_ne!(s, giver_stamp(&b, &[1, 2], &refs, false), "its contents");
    assert_ne!(s, giver_stamp(&a, &[1], &refs, false), "what it gave up");
    assert_ne!(
        s,
        giver_stamp(&a, &[1, 2], &refs[..1], false),
        "its anchors"
    );
    assert_ne!(s, giver_stamp(&a, &[1, 2], &refs, true));
}

/// With the library's file name (`salt`, as the `lib` personality gives
/// it), a member added keeps the names of the members turbolib makes; and
/// another file name gives other names.
#[test]
fn a_member_added_keeps_the_names() {
    let three = library(["msvc-a.obj", "msvc-b.obj", "msvc-c.obj"]);
    let mut four = three.clone();
    four.push(fixture("msvc-d.obj"));
    let names4 = ["a.obj", "b.obj", "c.obj", "d.obj"];
    let with = |salt: &'static [u8]| Options {
        salt,
        ..FOLD_LIBRARY
    };
    let x = run(&NAMES, &three, with(b"x.lib"));
    let y = run(&names4, &four, with(b"x.lib"));
    let z = run(&NAMES, &three, with(b"y.lib"));
    let types = |o: &Output<'_>| -> Vec<String> {
        synthesized(o)
            .into_iter()
            .filter(|n| n.starts_with("turbolib-types-"))
            .collect()
    };
    assert_eq!(types(&x).len(), 1);
    assert_eq!(types(&x), types(&y), "a member added: the same name");
    assert_ne!(types(&x), types(&z), "another library: another name");
    // Without a file name, the members' names stand in: a member added
    // renames it.
    let u = run(&NAMES, &three, FOLD_LIBRARY);
    let v = run(&names4, &four, FOLD_LIBRARY);
    assert_ne!(types(&u), types(&v));
}

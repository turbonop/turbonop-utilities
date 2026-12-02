//! The state's encoding and the member that holds it; and folding from
//! the previous library: what is kept, what is written unfolded, what is
//! dropped, and when it folds afresh.

use super::*;
use crate::MovedNames;
use crate::coff::rewrite::debug::tests::{fixture, inputs};
use crate::coff::rewrite::precomp::tests::FOLD_LIBRARY;
use crate::coff::rewrite::{Options, rewrite};
use crate::options::Pull;

fn entry(name: &str, kind: Kind, hot: bool) -> Entry {
    Entry {
        name: name.as_bytes().to_vec(),
        kind,
        hash: 0x0123_4567_89AB_CDEF_0011_2233_4455_6677,
        size: 1234,
        hot,
        index_only: (kind == Kind::Made).then(|| vec![b"__turbolib$anchor$x".to_vec()]),
        index_defined: vec![b"a".to_vec(), b"bb".to_vec()],
        names: vec![b"c".to_vec()],
        saved: 77,
        moved: vec![b"d".to_vec()],
    }
}

#[test]
fn the_state_reads_back_as_written() {
    let state = State {
        fingerprint: 42,
        entries: vec![
            entry("turbolib-types-1.obj", Kind::Made, false),
            entry("a.obj", Kind::Input, false),
            entry("b.obj", Kind::Input, true),
            entry("turbolib0-2.obj", Kind::Made, false),
        ],
    };
    let member = object(0x8664, &write_state(&state));
    assert_eq!(read_state(&member), Some(state));
}

#[test]
fn a_damaged_state_is_none() {
    let state = State {
        fingerprint: 7,
        entries: vec![entry("a.obj", Kind::Input, false)],
    };
    let member = object(0x8664, &write_state(&state));
    // Cut short, a byte past its end, another version.
    for cut in [member.len() - 1, 70, 61] {
        assert_eq!(read_state(&member[..cut]), None, "cut at {cut}");
    }
    let mut longer = write_state(&state);
    longer.push(0);
    assert_eq!(read_state(&object(0x8664, &longer)), None);
    let mut other = write_state(&state);
    other[16] = 4;
    assert_eq!(read_state(&object(0x8664, &other)), None);
}

#[test]
fn the_state_member_has_no_symbols_and_drops_from_links() {
    let member = object(0x8664, b"x");
    assert_eq!(&member[0..2], &0x8664u16.to_le_bytes());
    // One section; no symbol table, no symbols.
    assert_eq!(&member[2..4], &1u16.to_le_bytes());
    assert_eq!(&member[8..16], &[0; 8]);
    let characteristics = u32::from_le_bytes(member[56..60].try_into().unwrap());
    assert_eq!(characteristics & 0x0800, 0x0800, "LNK_REMOVE");
    assert_eq!(characteristics & 0x0200, 0x0200, "LNK_INFO");
    assert_eq!(section_data(&member), Some(&b"x"[..]));
    assert_eq!(externals(&member), Externals::default());
}

#[test]
fn the_machine_is_the_first_objects() {
    let import = [
        0u8, 0, 0xFF, 0xFF, 0, 0, 0x64, 0x86, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    ];
    let mut big = [0u8; 20];
    big[2..4].copy_from_slice(&[0xFF, 0xFF]);
    big[4..6].copy_from_slice(&2u16.to_le_bytes());
    big[6..8].copy_from_slice(&0xAA64u16.to_le_bytes());
    let mut regular = [0u8; 20];
    regular[0..2].copy_from_slice(&0x14Cu16.to_le_bytes());
    let input = |data: &'static [u8]| Input {
        name: b"m.obj",
        data,
    };
    let import: &'static [u8] = Box::leak(Box::new(import));
    let big: &'static [u8] = Box::leak(Box::new(big));
    let regular: &'static [u8] = Box::leak(Box::new(regular));
    assert_eq!(
        machine(&[input(import), input(big), input(regular)]),
        0xAA64
    );
    assert_eq!(machine(&[input(import), input(regular)]), 0x14C);
    assert_eq!(machine(&[input(import)]), 0);
}

// Folding from the previous library.

const NAMES: [&str; 3] = ["a.obj", "b.obj", "c.obj"];
const FINGERPRINT: u128 = 0xF1F2;

fn datas() -> Vec<Vec<u8>> {
    ["msvc-a.obj", "msvc-b.obj", "msvc-c.obj"]
        .iter()
        .map(|f| fixture(f))
        .collect()
}

/// An archive of `members` (names in a long-names table, as lib.exe
/// writes them; no index, which `reuse` doesn't read).
fn archive(members: &[(String, Vec<u8>)]) -> Vec<u8> {
    let mut names = Vec::new();
    let mut offsets = Vec::new();
    for (n, _) in members {
        offsets.push(names.len());
        names.extend_from_slice(n.as_bytes());
        names.push(0);
    }
    let mut out = b"!<arch>\n".to_vec();
    let member = |out: &mut Vec<u8>, name: &str, data: &[u8]| {
        let header = format!(
            "{name:<16}{:<12}{:<6}{:<6}{:<8}{:<10}`\n",
            0,
            "",
            "",
            0,
            data.len()
        );
        out.extend_from_slice(header.as_bytes());
        out.extend_from_slice(data);
        if data.len() % 2 == 1 {
            out.push(b'\n');
        }
    };
    member(&mut out, "//", &names);
    for ((_, data), at) in members.iter().zip(offsets) {
        member(&mut out, &format!("/{at}"), data);
    }
    out
}

fn options(previous: Option<&[u8]>, waste: u32) -> Options<'_> {
    Options {
        pull: Pull::Preserve,
        moved_names: MovedNames::Commons,
        salt: b"l.lib",
        incremental: Some(Incremental {
            previous,
            fingerprint: FINGERPRINT,
            max_waste_percent: waste,
            max_changed_percent: 100,
        }),
        ..FOLD_LIBRARY
    }
}

fn files(output: &Output<'_>) -> Vec<(String, Vec<u8>)> {
    output
        .members
        .iter()
        .map(|m| {
            (
                String::from_utf8_lossy(&m.name).into_owned(),
                m.file().into_owned(),
            )
        })
        .collect()
}

/// The library `output` is, as an archive's bytes.
fn written(output: &Output<'_>) -> Vec<u8> {
    archive(&files(output))
}

fn fold<'a>(
    datas: &'a [Vec<u8>],
    names: &'a [&str],
    previous: Option<&'a [u8]>,
    waste: u32,
) -> Output<'a> {
    let i = inputs(names, datas);
    rewrite(&i, options(previous, waste))
}

fn incremental<'o>(output: &'o Output<'_>) -> &'o Report {
    output
        .report
        .incremental
        .as_ref()
        .expect("an incremental report")
}

fn synthesized(output: &Output<'_>) -> usize {
    output
        .members
        .iter()
        .filter(|m| m.name.starts_with(b"turbolib0-"))
        .count()
}

/// The first fold has no previous library: folded afresh, with the state
/// last. Folded again from it with nothing changed: every member the same
/// bytes, in the same order, and the state the same.
#[test]
fn nothing_changed_keeps_every_member() {
    let datas = datas();
    let first = fold(&datas, &NAMES, None, 10);
    assert_eq!(incremental(&first).fresh, Some(Fresh::NoPrevious));
    let last = first.members.last().unwrap();
    assert!(last.name.starts_with(STATE_PREFIX), "the state last");
    assert!(synthesized(&first) > 0, "something folded");
    let previous = written(&first);
    let second = fold(&datas, &NAMES, Some(&previous), 10);
    let r = incremental(&second);
    assert_eq!(
        (r.fresh, r.reused, r.hot_new, r.removed, r.dropped),
        (None, 3, 0, 0, 0)
    );
    assert_eq!(files(&second), files(&first));
}

/// One member changed: written as its input is (unfolded), every other
/// member, the synthesized one included, the previous bytes; the state
/// marks it hot, and it stays hot (unfolded) in the fold after, though it
/// didn't change again.
#[test]
fn a_changed_member_is_written_unfolded() {
    let datas = datas();
    let first = fold(&datas, &NAMES, None, 100);
    let previous = written(&first);
    // c.obj recompiled: another stamp.
    let mut edited = datas.clone();
    edited[2][4] ^= 1;
    let second = fold(&edited, &NAMES, Some(&previous), 100);
    let r = incremental(&second);
    assert_eq!((r.fresh, r.reused, r.hot_new, r.hot_kept), (None, 2, 1, 0));
    let before = files(&first);
    for (name, data) in files(&second) {
        if name == "c.obj" {
            assert_eq!(data, edited[2], "c.obj as its input");
        } else if !name.starts_with("turbolib-state-") {
            let old = before.iter().find(|(n, _)| *n == name).expect("kept");
            assert_eq!(data, old.1, "{name}: the previous bytes");
        }
    }
    assert_eq!(synthesized(&second), synthesized(&first));
    let previous = written(&second);
    let third = fold(&edited, &NAMES, Some(&previous), 100);
    let r = incremental(&third);
    assert_eq!((r.fresh, r.reused, r.hot_new, r.hot_kept), (None, 3, 0, 1));
    assert_eq!(files(&third), files(&second));
}

/// Every member that refers to a synthesized member changed: it is left
/// out (nothing would load it).
#[test]
fn a_synthesized_member_no_one_refers_to_is_dropped() {
    let datas = datas();
    let first = fold(&datas, &NAMES, None, 100);
    let previous = written(&first);
    let mut edited = datas.clone();
    for d in &mut edited {
        d[4] ^= 1;
    }
    let second = fold(&edited, &NAMES, Some(&previous), 100);
    let r = incremental(&second);
    assert_eq!((r.fresh, r.hot_new), (None, 3));
    assert_eq!(r.dropped as usize, synthesized(&first), "{r:?}");
    assert_eq!(synthesized(&second), 0);
}

/// A member added is written unfolded; one removed is left out.
#[test]
fn members_added_and_removed() {
    let datas = datas();
    let first = fold(&datas, &NAMES, None, 100);
    let previous = written(&first);
    let names = ["a.obj", "b.obj", "d.obj"];
    let second = fold(&datas, &names, Some(&previous), 100);
    let r = incremental(&second);
    assert_eq!((r.fresh, r.reused, r.hot_new, r.removed), (None, 2, 1, 1));
    assert!(second.members.iter().any(|m| &*m.name == b"d.obj"));
    assert!(!second.members.iter().any(|m| &*m.name == b"c.obj"));
}

/// Folded afresh: other settings (fingerprint), a previous library that
/// isn't an archive or has no state, two inputs of one name, too much
/// unfolded; and a fresh fold has a state again, nothing hot.
#[test]
fn when_it_folds_afresh() {
    let datas = datas();
    let first = fold(&datas, &NAMES, None, 10);
    let previous = written(&first);
    let i = inputs(&NAMES, &datas);
    let other = Options {
        incremental: Some(Incremental {
            previous: Some(&previous),
            fingerprint: FINGERPRINT + 1,
            max_waste_percent: 10,
            max_changed_percent: 100,
        }),
        ..options(None, 10)
    };
    assert_eq!(
        incremental(&rewrite(&i, other)).fresh,
        Some(Fresh::Mismatch)
    );
    let junk = fold(&datas, &NAMES, Some(b"not an archive"), 10);
    assert_eq!(incremental(&junk).fresh, Some(Fresh::Unreadable));
    let stateless: Vec<(String, Vec<u8>)> = files(&first)
        .into_iter()
        .filter(|(n, _)| !n.starts_with("turbolib-state-"))
        .collect();
    let stateless = archive(&stateless);
    let r = fold(&datas, &NAMES, Some(&stateless), 10);
    assert_eq!(incremental(&r).fresh, Some(Fresh::NoState));
    let twice = ["a.obj", "a.obj", "c.obj"];
    let r = fold(&datas, &twice, Some(&previous), 10);
    assert_eq!(incremental(&r).fresh, Some(Fresh::DuplicateNames));
    let mut edited = datas.clone();
    edited[1][4] ^= 1;
    let r = fold(&edited, &NAMES, Some(&previous), 10);
    assert_eq!(incremental(&r).fresh, Some(Fresh::Waste));
    assert!(r.members.last().unwrap().name.starts_with(STATE_PREFIX));
    let again = written(&r);
    let r = fold(&edited, &NAMES, Some(&again), 10);
    let i = incremental(&r);
    assert_eq!((i.fresh, i.reused, i.hot_kept), (None, 3, 0));
}

/// A synthesized member still loaded (a kept member refers to it) that
/// holds a name no kept member gave up: folded afresh.
#[test]
fn a_stale_copy_folds_afresh() {
    let datas = datas();
    let first = fold(&datas, &NAMES, None, 100);
    // The state, with a name added to what the synthesized member defines
    // (as a member whose givers all changed would have).
    let mut members = files(&first);
    let (_, data) = members
        .iter_mut()
        .find(|(n, _)| n.starts_with("turbolib-state-"))
        .unwrap();
    let mut state = read_state(data).unwrap();
    let synth = state
        .entries
        .iter_mut()
        .find(|e| e.name.starts_with(b"turbolib0-"))
        .unwrap();
    synth.names.push(b"?stale@@YAXXZ".to_vec());
    *data = object(0x8664, &write_state(&state));
    let previous = archive(&members);
    let r = fold(&datas, &NAMES, Some(&previous), 100);
    assert_eq!(incremental(&r).fresh, Some(Fresh::StaleCopies));
}

/// The state records what each member turbolib made defines, and the
/// anchors each giver refers to.
#[test]
fn the_state_names_definitions_and_anchors() {
    let datas = datas();
    let first = fold(&datas, &NAMES, None, 100);
    let state = read_state(&first.members.last().unwrap().file()).unwrap();
    let synth = state
        .entries
        .iter()
        .find(|e| e.name.starts_with(b"turbolib0-"))
        .unwrap();
    let anchor = synth
        .index_only
        .as_ref()
        .unwrap()
        .iter()
        .find(|n| n.starts_with(ANCHOR_PREFIX))
        .unwrap();
    assert!(synth.names.contains(anchor), "it defines its anchor");
    assert!(synth.names.len() > 1, "and the copies it holds");
    let givers: Vec<&Entry> = state
        .entries
        .iter()
        .filter(|e| e.kind == Kind::Input && e.names.contains(anchor))
        .collect();
    assert!(givers.len() >= 2, "its givers refer to it");
    for g in givers {
        assert!(
            !g.index_defined.is_empty(),
            "a giver's commons are indexed as definitions"
        );
    }
}

/// Under aliases too: a giver's moved names are its aliases' weak
/// externals, recorded as given up, so nothing changed keeps every member
/// (not a stale copy).
#[test]
fn aliases_keep_every_member_too() {
    let datas = datas();
    let names = NAMES;
    let aliases = |previous| Options {
        pull: Pull::Relaxed,
        moved_names: MovedNames::Aliases,
        ..options(previous, 10)
    };
    let i = inputs(&names, &datas);
    let first = rewrite(&i, aliases(None));
    assert!(synthesized(&first) > 0, "something folded");
    let previous = written(&first);
    let second = rewrite(&i, aliases(Some(&previous)));
    let r = incremental(&second);
    assert_eq!((r.fresh, r.reused), (None, 3));
    assert_eq!(files(&second), files(&first));
}

/// More members changed than `max_changed_percent` allows: folded afresh
/// (a change link.exe relinks in full anyway); at the limit, kept.
#[test]
fn many_changed_folds_afresh() {
    let datas = datas();
    let first = fold(&datas, &NAMES, None, 100);
    let previous = written(&first);
    let mut edited = datas.clone();
    edited[0][4] ^= 1;
    let with = |limit| Options {
        incremental: Some(Incremental {
            previous: Some(&previous),
            fingerprint: FINGERPRINT,
            max_waste_percent: 100,
            max_changed_percent: limit,
        }),
        ..options(None, 100)
    };
    let i = inputs(&NAMES, &edited);
    // One of three changed: 33%.
    assert_eq!(
        incremental(&rewrite(&i, with(30))).fresh,
        Some(Fresh::ManyChanged)
    );
    assert_eq!(incremental(&rewrite(&i, with(34))).fresh, None);
    // A member removed counts as changed.
    let two = ["a.obj", "b.obj"];
    let i = inputs(&two, &datas[..2]);
    assert_eq!(
        incremental(&rewrite(&i, with(40))).fresh,
        Some(Fresh::ManyChanged)
    );
    assert_eq!(incremental(&rewrite(&i, with(50))).fresh, None);
}

/// At a waste limit of 100%, every member hot (all the saving given back)
/// still keeps the previous library's decisions: a fresh fold would turn
/// their own copies back into commons, which link.exe refuses for a member
/// it reads again ("previously initialized and is now common": the LLVM
/// replay's steps 161 and 162, run with a 50% limit). Past 99%, folded
/// afresh.
#[test]
fn every_member_hot_isnt_waste_at_100() {
    let datas = datas();
    let first = fold(&datas, &NAMES, None, 100);
    let previous = written(&first);
    let mut edited = datas.clone();
    for d in &mut edited {
        d[4] ^= 1;
    }
    let r = fold(&edited, &NAMES, Some(&previous), 100);
    let i = incremental(&r);
    assert_eq!(i.fresh, None, "{i:?}");
    assert!(i.saving > 0 && i.given_back == i.saving, "{i:?}");
    let r = fold(&edited, &NAMES, Some(&previous), 99);
    assert_eq!(incremental(&r).fresh, Some(Fresh::Waste));
}

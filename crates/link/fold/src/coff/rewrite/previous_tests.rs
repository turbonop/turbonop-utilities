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
        saved: 77,
        index_only: kind == Kind::Made,
        index_defined: kind == Kind::Input && !hot,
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
    other[16] = 5;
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
            refold: false,
            share_types: false,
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
            refold: false,
            share_types: false,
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
/// holds a name no kept member gave up: folded afresh. One no kept member
/// refers to: left out. One without an anchor (the types member): kept.
#[test]
fn which_made_members_stay() {
    let set = |names: &[&'static [u8]]| -> turbonop_hash::Set<&'static [u8]> {
        names.iter().copied().collect()
    };
    let a: &[u8] = b"__turbolib$anchor$a";
    let b: &[u8] = b"__turbolib$anchor$b";
    let defined_a = vec![a.to_vec(), b"x".to_vec(), b"y".to_vec()];
    let defined_b = vec![b.to_vec(), b"z".to_vec()];
    let types = vec![b"__@@_PchSym_turbolib_1".to_vec()];
    let made = [
        (Some(a), defined_a.as_slice()),
        (Some(b), defined_b.as_slice()),
        (None, types.as_slice()),
    ];
    // a referred to, x and y given up; b referred to by no kept member.
    assert_eq!(
        kept_made(&made, &set(&[a]), &set(&[b"x", b"y"])),
        Ok(vec![true, false, true])
    );
    // y given up by no kept member: stale.
    assert_eq!(
        kept_made(&made, &set(&[a]), &set(&[b"x"])),
        Err(Fresh::StaleCopies)
    );
}

/// What the state no longer records is read back from the members: a
/// synthesized member's anchor and definitions, a giver's anchors and the
/// commons it keeps (not its input's), and the index names they give.
#[test]
fn folds_read_back_from_the_members() {
    let datas = datas();
    let first = fold(&datas, &NAMES, None, 100);
    let synth = first
        .members
        .iter()
        .find(|m| m.name.starts_with(b"turbolib0-"))
        .unwrap();
    let (anchor, defined) = made_names(&synth.file());
    let anchor = anchor.expect("an anchor");
    assert!(defined.len() > 1, "the copies it holds");
    assert_eq!(own_index_names(&defined), vec![anchor.clone()]);
    assert_eq!(synth.index_only.as_deref(), Some(&[anchor.clone()][..]));
    let mut givers = 0;
    for (k, name) in NAMES.iter().enumerate() {
        let m = first
            .members
            .iter()
            .find(|m| &*m.name == name.as_bytes())
            .unwrap();
        let g = giver(&m.file(), &datas[k]);
        if g.anchors.contains(&anchor) {
            givers += 1;
            let mut want = m.index_defined.clone();
            let mut got = g.commons.clone();
            want.sort();
            got.sort();
            assert_eq!(got, want, "{name}: its commons are what the index lists");
            assert!(!got.is_empty());
        }
    }
    assert!(givers >= 2, "its givers refer to it");
    // And the state is small: no names but the members'.
    let state = first.members.last().unwrap().file();
    let names: usize = first.members.iter().map(|m| m.name.len()).sum();
    assert!(
        state.len() < 200 + names + 64 * first.members.len(),
        "{}",
        state.len()
    );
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
            refold: false,
            share_types: false,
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

/// `refold`: folded afresh whatever the previous library, with a state
/// the next fold reads.
#[test]
fn refold_folds_afresh() {
    let datas = datas();
    let first = fold(&datas, &NAMES, None, 100);
    let previous = written(&first);
    let i = inputs(&NAMES, &datas);
    let asked = Options {
        incremental: Some(Incremental {
            previous: Some(&previous),
            fingerprint: FINGERPRINT,
            max_waste_percent: 100,
            max_changed_percent: 100,
            refold: true,
            share_types: false,
        }),
        ..options(None, 100)
    };
    let r = rewrite(&i, asked);
    assert_eq!(incremental(&r).fresh, Some(Fresh::Requested));
    assert!(r.members.last().unwrap().name.starts_with(STATE_PREFIX));
    let again = written(&r);
    let r = fold(&datas, &NAMES, Some(&again), 100);
    assert_eq!(incremental(&r).fresh, None);
}

/// A member written unfolded shares its types with the library's
/// precompiled-types member, which stays as it is: it names it (its
/// `LF_PRECOMP`, and its PCH symbol), not the PCH object it was compiled
/// with, and is smaller than its input.
#[test]
fn a_changed_member_shares_the_types_member() {
    let datas = datas();
    let first = fold(&datas, &NAMES, None, 100);
    let types = first
        .members
        .iter()
        .find(|m| m.name.starts_with(TYPES_PREFIX))
        .expect("a precompiled-types member");
    let previous = written(&first);
    // A member that shares types (smaller than its input), edited.
    let k = (0..NAMES.len())
        .find(|&k| {
            let m = first
                .members
                .iter()
                .find(|m| &*m.name == NAMES[k].as_bytes())
                .unwrap();
            m.len() < datas[k].len()
        })
        .expect("a member that shares types");
    let mut edited = datas.clone();
    edited[k][4] ^= 1;
    let i = inputs(&NAMES, &edited);
    let sharing = Options {
        incremental: Some(Incremental {
            previous: Some(&previous),
            fingerprint: FINGERPRINT,
            max_waste_percent: 100,
            max_changed_percent: 100,
            refold: false,
            share_types: true,
        }),
        ..options(None, 100)
    };
    let second = rewrite(&i, sharing);
    let r = incremental(&second);
    assert_eq!((r.fresh, r.hot_new, r.hot_shared), (None, 1, 1), "{r:?}");
    // And without it, written as it is.
    let plain = fold(&edited, &NAMES, Some(&previous), 100);
    assert_eq!(incremental(&plain).hot_shared, 0);
    let c = second
        .members
        .iter()
        .find(|m| &*m.name == NAMES[k].as_bytes())
        .unwrap()
        .file();
    assert!(c.len() < edited[k].len(), "smaller than its input");
    let named = |hay: &[u8], needle: &[u8]| hay.windows(needle.len()).any(|w| w == needle);
    assert!(
        named(&c, &types.name),
        "its LF_PRECOMP names the types member"
    );
    let symbol = externals(&types.file())
        .defined
        .into_iter()
        .find(|n| n.starts_with(PCH_SYMBOL_PREFIX))
        .unwrap();
    assert!(
        externals(&c).undefined.contains(&symbol),
        "it refers to its PCH symbol"
    );
    // The types member is the previous one, byte for byte.
    let again = second
        .members
        .iter()
        .find(|m| m.name == types.name)
        .unwrap();
    assert_eq!(again.file(), types.file());
}

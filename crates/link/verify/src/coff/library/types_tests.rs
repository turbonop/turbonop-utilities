//! The types check on libraries the engine shared types of, on the
//! fixtures of `tools/turbonop-lib/debug` (`testdata/coff/fold`): users of PCH
//! objects outside the library (`xpch.lib`), and of one in it.

use super::super::tests::{archive, fails};
use super::super::verify_with;
use crate::Options;
use crate::report::{Report, Severity};
use std::borrow::Cow;
use turbonop_codeview::types::leaf;
use turbonop_coff_object::{File, SectionData};
use turbonop_fold::coff::rewrite::{self, Precomp};

fn fixture(name: &str) -> Vec<u8> {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../../testdata/coff/fold")
        .join(name);
    std::fs::read(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()))
}

fn named(names: &[&str]) -> Vec<(Vec<u8>, Vec<u8>)> {
    names
        .iter()
        .map(|n| (n.as_bytes().to_vec(), fixture(n)))
        .collect()
}

/// `members` with their types shared (nothing folded), PCH objects outside the
/// library taken from `pch_files`: the rewritten members.
fn shared(members: &[(Vec<u8>, Vec<u8>)], pch_files: &[&[u8]]) -> Vec<(Vec<u8>, Vec<u8>)> {
    let inputs: Vec<turbonop_fold::Input<'_>> = members
        .iter()
        .map(|(n, d)| turbonop_fold::Input { name: n, data: d })
        .collect();
    let files: Vec<turbonop_fold::PchFile<'_>> = pch_files
        .iter()
        .map(|d| turbonop_fold::PchFile {
            path: b"pch",
            data: d,
        })
        .collect();
    let out = rewrite::rewrite(
        &inputs,
        turbonop_fold::Options {
            pull: turbonop_fold::Pull::Preserve,
            fold: turbonop_fold::Fold::None,
            precomp: Precomp::Library { min: 2 },
            min_saving: 0,
            pch_files: &files,
            ..turbonop_fold::Options::DEFAULT
        },
    );
    out.members
        .iter()
        .map(|m| (m.name.to_vec(), m.file().into_owned()))
        .collect()
}

fn check(original: &[u8], rewritten: &[u8], pch_files: &[&[u8]]) -> Report {
    verify_with(original, rewritten, &Options::default(), pch_files).unwrap()
}

const READ: &str = "members whose types changed, read through them";
const UNREAD: &str = "members whose types changed but whose original can't be read through them (a PCH object not given: pch=)";
const DIFFERENT: &str = "members whose debug information reads differently through their types";

#[test]
fn users_of_pch_objects_outside_the_library_read_the_same() {
    let members = named(&["xa1.obj", "xa2.obj", "xa3.obj", "xb1.obj", "xb2.obj"]);
    let lib = fixture("xpch.lib");
    let original = archive(&members, None);
    let rewritten = archive(&shared(&members, &[&lib]), None);
    let r = check(&original, &rewritten, &[&lib]);
    fails(&r, &[]);
    assert_eq!(r.checked_count(READ), 5, "{}", r.text());
    // Each PCH object alone, as objects, the same.
    let (a, b) = (fixture("xpch-a.obj"), fixture("xpch-b.obj"));
    let r = check(&original, &rewritten, &[&b, &a]);
    assert_eq!(r.checked_count(READ), 5, "{}", r.text());
    // Without them, the originals can't be read: unchecked, not failed.
    let r = check(&original, &rewritten, &[]);
    fails(&r, &[]);
    assert_eq!(r.checked_count(READ), 0);
    assert_eq!(r.finding(Severity::Unchecked, UNREAD).unwrap().count, 5);
    // With PCH A alone, B's users are unchecked.
    let r = check(&original, &rewritten, &[&a]);
    assert_eq!(r.checked_count(READ), 3);
    assert_eq!(r.finding(Severity::Unchecked, UNREAD).unwrap().count, 2);
}

#[test]
fn users_of_a_pch_object_in_the_library_read_the_same() {
    let members = named(&[
        "msvc-a.obj",
        "msvc-b.obj",
        "msvc-pch.obj",
        "msvc-u1.obj",
        "msvc-u2.obj",
    ]);
    let original = archive(&members, None);
    let rewritten = archive(&shared(&members, &[]), None);
    let r = check(&original, &rewritten, &[]);
    fails(&r, &[]);
    assert_eq!(r.checked_count(READ), 4, "{}", r.text());
}

/// A changed record of the precompiled-types member: its users name other
/// records now.
#[test]
fn a_changed_shared_record_is_caught() {
    let members = named(&["xa1.obj", "xa2.obj", "xa3.obj"]);
    let lib = fixture("xpch.lib");
    let original = archive(&members, None);
    let mut rewritten = shared(&members, &[&lib]);
    let pch = rewritten
        .iter_mut()
        .find(|(n, _)| n.starts_with(b"turbonop-lib-types-"))
        .expect("a precompiled-types member");
    let File::Object(mut o) = File::parse(&pch.1).unwrap() else {
        panic!("an object");
    };
    for s in &mut o.sections {
        if s.name.as_bytes() != b".debug$P" {
            continue;
        }
        let mut d = s.bytes().to_vec();
        // The first structure's name, a byte of it changed.
        let mut at = 4;
        loop {
            let len = usize::from(u16::from_le_bytes([d[at], d[at + 1]]));
            if u16::from_le_bytes([d[at + 2], d[at + 3]]) == leaf::LF_STRUCTURE {
                d[at + 4 + 18 + 2] ^= 0x20;
                break;
            }
            at += 2 + len;
        }
        s.data = SectionData::Bytes(Cow::Owned(d));
    }
    pch.1 = o.write().unwrap();
    let r = check(&original, &archive(&rewritten, None), &[&lib]);
    fails(&r, &[DIFFERENT]);
}

/// A type section: the C13 signature, an `LF_PRECOMP` of indices from
/// `start`, `count` of them, then `pointers` records of `LF_POINTER` to
/// `int`.
fn precomp_user(start: u32, count: u32, pointers: usize) -> Vec<u8> {
    let mut v = turbonop_codeview::c13::CV_SIGNATURE_C13
        .to_le_bytes()
        .to_vec();
    // length, kind, start, count, signature, "p".
    v.extend(16u16.to_le_bytes());
    v.extend(leaf::LF_PRECOMP.to_le_bytes());
    v.extend(start.to_le_bytes());
    v.extend(count.to_le_bytes());
    v.extend(0x1234u32.to_le_bytes());
    v.extend(b"p\0");
    for _ in 0..pointers {
        v.extend(10u16.to_le_bytes());
        v.extend(leaf::LF_POINTER.to_le_bytes());
        v.extend(0x74u32.to_le_bytes());
        v.extend(0x0001_000Cu32.to_le_bytes());
    }
    v
}

#[test]
fn a_precomp_range_past_the_last_index_is_an_error() {
    let types = precomp_user(u32::MAX, 2, 1);
    assert_eq!(super::precomp_of(&types), None);
    assert!(super::stream(&types, None).is_err());
    // A range that fits, but records after it that don't.
    let types = precomp_user(u32::MAX - 2, 2, 2);
    assert!(super::precomp_of(&types).is_some());
    assert!(super::stream(&types, None).is_err());
    let types = precomp_user(0x1000, 2, 2);
    assert_eq!(
        super::stream(&types, None).map(|s| s.base).ok(),
        Some(0x1002)
    );
}

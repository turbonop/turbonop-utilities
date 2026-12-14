//! Tests of PCH objects outside the library (`--pch`), on the fixtures
//! that `tools/turbonop-lib/debug/external-pch.cmd` builds
//! (`testdata/coff/fold`): users of PCH A (`xa1` to `xa3`, naming its
//! symbol), of PCH B (`xb1`, `xb2`, built with `/Yl-`), and of PCH C (`xc1`,
//! `xc2`: a large type graph and nothing of their own, so unprofitable),
//! and `xpch.lib`, the three PCH objects and `msvc-pch.obj` archived
//! together.

use super::super::debug::tests::{RELAXED, check_with, fixture, inputs, object};
use super::super::precomp::tests::{
    FOLD_LIBRARY, LIBRARY, check_members_through, datas, originals, pchs, run,
};
use super::super::{Options, Output, Unfoldable, gathered as rewrite};
use super::*;
use turbonop_coff_object::SectionData;

const A_USERS: [&str; 3] = ["xa1.obj", "xa2.obj", "xa3.obj"];
const B_USERS: [&str; 2] = ["xb1.obj", "xb2.obj"];
const C_USERS: [&str; 2] = ["xc1.obj", "xc2.obj"];

fn file<'a>(path: &'a str, data: &'a [u8]) -> PchFile<'a> {
    PchFile {
        path: path.as_bytes(),
        data,
    }
}

fn with<'a>(options: Options<'a>, files: &'a [PchFile<'a>]) -> Options<'a> {
    Options {
        pch_files: files,
        ..options
    }
}

/// The output's members' names and bytes.
fn bytes(out: &Output<'_>) -> Vec<(Vec<u8>, Vec<u8>)> {
    out.members
        .iter()
        .map(|m| (m.name.to_vec(), m.data.to_vec()))
        .collect()
}

/// The report's entry for the PCH object of `signature`.
fn entry(out: &Output<'_>, signature: u32) -> ExternalPch {
    out.report
        .external
        .pchs
        .iter()
        .find(|p| p.signature == signature)
        .unwrap_or_else(|| panic!("{signature:#x}: {:?}", out.report.external))
        .clone()
}

/// A PCH object's `LF_ENDPRECOMP` signature.
fn signature(data: &[u8]) -> u32 {
    glance(data).expect("a PCH object").signature
}

/// `data` (an object) with its `.debug$P` changed by `f`.
fn edited(data: &[u8], f: impl Fn(&mut Vec<u8>)) -> Vec<u8> {
    let mut o = object(data);
    for s in &mut o.sections {
        if s.name.as_bytes() == b".debug$P" {
            let mut d = s.bytes().to_vec();
            f(&mut d);
            s.data = SectionData::Bytes(Cow::Owned(d));
        }
    }
    o.write().unwrap()
}

/// Where each record of a type section starts (signature first), with its
/// kind.
fn records(d: &[u8]) -> Vec<(usize, u16)> {
    let mut v = Vec::new();
    let mut at = 4;
    while at + 4 <= d.len() {
        let len = usize::from(u16::from_le_bytes([d[at], d[at + 1]]));
        v.push((at, u16::from_le_bytes([d[at + 2], d[at + 3]])));
        at += 2 + len;
    }
    v
}

/// `pch` with one more record before its `LF_ENDPRECOMP` (an empty
/// argument list): its signature, but a count its users' don't end at.
fn one_more_record(pch: &[u8]) -> Vec<u8> {
    edited(pch, |d| {
        let (at, _) = *records(d)
            .iter()
            .find(|r| r.1 == leaf::LF_ENDPRECOMP)
            .unwrap();
        let mut record = 6u16.to_le_bytes().to_vec();
        record.extend_from_slice(&leaf::LF_ARGLIST.to_le_bytes());
        record.extend_from_slice(&0u32.to_le_bytes());
        d.splice(at..at, record);
    })
}

/// `pch` with one byte of a structure's name changed: its signature and
/// count, but other records.
fn other_records(pch: &[u8]) -> Vec<u8> {
    edited(pch, |d| {
        let (at, _) = *records(d)
            .iter()
            .find(|r| r.1 == leaf::LF_STRUCTURE)
            .unwrap();
        // count, properties, field list, derived, vshape, size (a numeric
        // leaf below 0x8000), then the name.
        let name = at + 4 + 2 + 2 + 4 + 4 + 4 + 2;
        d[name] ^= 0x20;
    })
}

#[test]
fn an_object_outside_the_library_is_absorbed_and_never_written() {
    let d = datas(&A_USERS);
    let pch = fixture("xpch-a.obj");
    let files = [file("C:\\pch\\xpch-a.obj", &pch)];
    let out = run(&A_USERS, &d, with(LIBRARY, &files));
    let e = entry(&out, signature(&pch));
    assert_eq!(e.decision, Decision::Absorbed, "{e:?}");
    assert_eq!((e.named_users, e.unnamed_users), (3, 0));
    assert!(e.saving > e.cost, "{e:?}");
    assert_eq!(e.file, b"C:\\pch\\xpch-a.obj");
    assert_eq!(e.member, None);
    assert_eq!(out.report.types.absorbed, 3);
    assert_eq!(out.report.types.sharing, 3);
    // No member of the output is the PCH object, or holds its symbol.
    assert_eq!(out.members.len(), 4);
    for m in &out.members {
        assert!(!m.name.starts_with(b"xpch"));
    }
    // Every member reads the same through the shared types as it did
    // through PCH A, and is smaller.
    for options in [LIBRARY, FOLD_LIBRARY] {
        let n = check_members_through(
            &A_USERS,
            &d,
            std::slice::from_ref(&pch),
            with(options, &files),
            1,
        );
        assert_eq!(n, 3, "{options:?}");
    }
    // Without it, they keep their types (and nothing shares).
    let out = run(&A_USERS, &d, LIBRARY);
    assert!(pchs(&out).is_empty());
    for (m, data) in originals(&out).iter().zip(&d) {
        assert_eq!(m.data.as_ref(), &data[..]);
    }
}

#[test]
fn an_archive_of_pch_objects_is_searched() {
    let names = ["xa1.obj", "xa2.obj", "xa3.obj", "xb1.obj", "xb2.obj"];
    let d = datas(&names);
    let lib = fixture("xpch.lib");
    let files = [file("xpch.lib", &lib)];
    let out = run(&names, &d, with(FOLD_LIBRARY, &files));
    let r = &out.report.external;
    // Four objects looked at; only the two the users name read.
    assert_eq!((r.files, r.objects), (1, 4));
    assert_eq!(r.pchs.len(), 2, "{r:?}");
    let a = entry(&out, signature(&fixture("xpch-a.obj")));
    let b = entry(&out, signature(&fixture("xpch-b.obj")));
    assert_eq!(a.member.as_deref(), Some(&b"xpch-a.obj"[..]));
    assert_eq!(b.member.as_deref(), Some(&b"xpch-b.obj"[..]));
    assert_eq!(a.decision, Decision::Absorbed, "{a:?}");
    assert_eq!(b.decision, Decision::Absorbed, "{b:?}");
    assert_eq!((b.named_users, b.unnamed_users), (0, 2));
    assert!(b.fold_saving > 0, "{b:?}");
    assert_eq!(out.report.types.absorbed, 5);
    let pch_objects = [fixture("xpch-a.obj"), fixture("xpch-b.obj")];
    for options in [LIBRARY, FOLD_LIBRARY] {
        let n = check_members_through(&names, &d, &pch_objects, with(options, &files), 1);
        assert_eq!(n, 5, "{options:?}");
    }
    // The /Yl- users' units fold now, with their debug information.
    assert!(
        !out.report
            .not_folded
            .contains_key(&Unfoldable::PrecompMissing)
    );
    assert!(out.report.groups > 0);
}

#[test]
fn yl_minus_users_fold_with_copies_of_its_records() {
    let d = datas(&B_USERS);
    let pch = fixture("xpch-b.obj");
    let files = [file("xpch-b.obj", &pch)];
    // Without it, their units with debug information can't fold.
    let out = rewrite(&inputs(&B_USERS, &d), RELAXED);
    assert!(
        out.report
            .not_folded
            .contains_key(&Unfoldable::PrecompMissing)
    );
    // With it, they fold, and synthesized members copy its records.
    let out = rewrite(&inputs(&B_USERS, &d), with(RELAXED, &files));
    let e = entry(&out, signature(&pch));
    assert_eq!(e.decision, Decision::Copied, "{e:?}");
    assert!(e.cost > 0 && e.fold_saving > e.cost, "{e:?}");
    assert!(
        !out.report
            .not_folded
            .contains_key(&Unfoldable::PrecompMissing)
    );
    let n = check_with(&B_USERS, &d, Some("xpch-b.obj"), with(RELAXED, &files));
    assert!(n >= 20, "{n}");
    for m in &out.members {
        assert!(!m.name.starts_with(b"xpch"));
    }
}

#[test]
fn named_users_without_shared_types_dont_need_it() {
    let d = datas(&A_USERS);
    let pch = fixture("xpch-a.obj");
    let files = [file("xpch-a.obj", &pch)];
    let out = rewrite(&inputs(&A_USERS, &d), with(RELAXED, &files));
    assert_eq!(entry(&out, signature(&pch)).decision, Decision::NotNeeded);
    let without = rewrite(&inputs(&A_USERS, &d), RELAXED);
    assert_eq!(bytes(&out), bytes(&without));
    // Their units fold naming PCH A, as they do without it.
    let n = check_with(&A_USERS, &d, Some("xpch-a.obj"), with(RELAXED, &files));
    assert!(n >= 20, "{n}");
}

#[test]
fn an_unprofitable_pch_isnt_used() {
    // PCH C: its users reach all of its records and share nothing else.
    let d = datas(&C_USERS);
    let pch = fixture("xpch-c.obj");
    let files = [file("xpch-c.obj", &pch)];
    let out = run(&C_USERS, &d, with(LIBRARY, &files));
    let e = entry(&out, signature(&pch));
    assert_eq!(e.decision, Decision::Unprofitable, "{e:?}");
    assert!(e.cost > e.saving, "{e:?}");
    assert_eq!(bytes(&out), bytes(&run(&C_USERS, &d, LIBRARY)));
    // PCH A, profitable, isn't used once --min-saving asks for more than
    // it saves.
    let d = datas(&A_USERS);
    let pch = fixture("xpch-a.obj");
    let files = [file("xpch-a.obj", &pch)];
    let out = run(&A_USERS, &d, with(LIBRARY, &files));
    let net = entry(&out, signature(&pch)).net();
    assert!(net > 0);
    let at = |min_saving: u64| {
        run(
            &A_USERS,
            &d,
            Options {
                min_saving,
                ..with(LIBRARY, &files)
            },
        )
    };
    let out = at(net as u64);
    assert_eq!(entry(&out, signature(&pch)).decision, Decision::Absorbed);
    let out = at(net as u64 + 1);
    assert_eq!(
        entry(&out, signature(&pch)).decision,
        Decision::Unprofitable
    );
    assert_eq!(bytes(&out), bytes(&run(&A_USERS, &d, LIBRARY)));
}

#[test]
fn a_signature_no_user_names_reads_nothing() {
    // msvc-u1 and msvc-u2's PCH isn't PCH A.
    let names = ["msvc-u1.obj", "msvc-u2.obj", "msvc-a.obj", "msvc-b.obj"];
    let d = datas(&names);
    let pch = fixture("xpch-a.obj");
    let files = [file("xpch-a.obj", &pch)];
    for options in [RELAXED, LIBRARY, FOLD_LIBRARY] {
        let out = run(&names, &d, with(options, &files));
        assert!(out.report.external.pchs.is_empty());
        assert_eq!(out.report.external.objects, 1);
        assert_eq!(bytes(&out), bytes(&run(&names, &d, options)));
    }
}

#[test]
fn a_count_that_doesnt_end_its_records_is_no_match() {
    let d = datas(&A_USERS);
    let pch = one_more_record(&fixture("xpch-a.obj"));
    assert_eq!(signature(&pch), signature(&fixture("xpch-a.obj")));
    let files = [file("xpch-a.obj", &pch)];
    let out = run(&A_USERS, &d, with(LIBRARY, &files));
    assert_eq!(
        entry(&out, signature(&pch)).decision,
        Decision::Mismatch,
        "{:?}",
        out.report.external
    );
    assert_eq!(bytes(&out), bytes(&run(&A_USERS, &d, LIBRARY)));
}

#[test]
fn two_pchs_with_one_signature_are_no_ones() {
    let d = datas(&A_USERS);
    let real = fixture("xpch-a.obj");
    let other = other_records(&real);
    assert_eq!(signature(&other), signature(&real));
    let files = [file("a.obj", &real), file("other.obj", &other)];
    let out = run(&A_USERS, &d, with(LIBRARY, &files));
    assert_eq!(
        entry(&out, signature(&real)).decision,
        Decision::Ambiguous,
        "{:?}",
        out.report.external
    );
    assert_eq!(bytes(&out), bytes(&run(&A_USERS, &d, LIBRARY)));
    // One in the library and another outside it: neither is theirs.
    let mut names = A_USERS.to_vec();
    names.push("other.obj");
    let mut d2 = d.clone();
    d2.push(other.clone());
    let files = [file("a.obj", &real)];
    let out = run(&names, &d2, with(LIBRARY, &files));
    assert_eq!(entry(&out, signature(&real)).decision, Decision::Ambiguous);
    assert_eq!(out.report.types.absorbed, 0);
    // The library's own, given again outside it, is one PCH: the
    // library's serves, and nothing changes.
    let mut names = A_USERS.to_vec();
    names.push("xpch-a.obj");
    let mut d3 = d.clone();
    d3.push(real.clone());
    let out = run(&names, &d3, with(LIBRARY, &files));
    assert_eq!(entry(&out, signature(&real)).decision, Decision::InLibrary);
    assert_eq!(bytes(&out), bytes(&run(&names, &d3, LIBRARY)));
}

#[test]
fn the_output_depends_on_the_pchs_alone() {
    let names = ["xa1.obj", "xb1.obj", "xa2.obj", "xb2.obj", "xa3.obj"];
    let d = datas(&names);
    let lib = fixture("xpch.lib");
    let (a, b, c) = (
        fixture("xpch-a.obj"),
        fixture("xpch-b.obj"),
        fixture("xpch-c.obj"),
    );
    let unrelated = fixture("msvc-pch.obj");
    for options in [RELAXED, LIBRARY, FOLD_LIBRARY] {
        let lone = [file("xpch.lib", &lib)];
        let want = bytes(&run(&names, &d, with(options, &lone)));
        let orders: [&[PchFile<'_>]; 4] = [
            &[file("a", &a), file("b", &b)],
            &[file("b", &b), file("a", &a), file("b again", &b)],
            &[file("c", &c), file("x.lib", &lib), file("a", &a)],
            &[
                file("unrelated", &unrelated),
                file("x.lib", &lib),
                file("x.lib", &lib),
            ],
        ];
        for files in orders {
            assert_eq!(bytes(&run(&names, &d, with(options, files))), want);
        }
        // Files no user's PCH is in change nothing.
        let none = [file("c", &c), file("unrelated", &unrelated)];
        assert_eq!(
            bytes(&run(&names, &d, with(options, &none))),
            bytes(&run(&names, &d, options))
        );
    }
}

#[test]
fn what_isnt_a_pch_object_is_skipped() {
    let d = datas(&A_USERS);
    let pch = fixture("xpch-a.obj");
    let junk = b"not an object".to_vec();
    let user = fixture("xa1.obj");
    let files = [
        file("junk", &junk),
        file("a user", &user),
        file("xpch-a.obj", &pch),
    ];
    let out = run(&A_USERS, &d, with(LIBRARY, &files));
    assert_eq!(out.report.external.unreadable, vec![b"junk".to_vec()]);
    assert_eq!(out.report.external.objects, 2);
    assert_eq!(entry(&out, signature(&pch)).decision, Decision::Absorbed);
}

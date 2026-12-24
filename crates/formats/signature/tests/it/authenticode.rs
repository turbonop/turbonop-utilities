//! Files signtool signed (testdata/signature), altered.

use turbonop_signature::{Report, Roots, Status, of_file};

use crate::{put_u32, testdata, u32_at};

fn roots() -> Roots {
    let mut roots = Roots::default();
    roots.add(&testdata("signature/test-root.cer")).unwrap();
    roots
}

/// Where a 64-bit PE image's directory entry of its certificate table is.
pub fn security_entry(data: &[u8]) -> usize {
    u32_at(data, 0x3C) + 24 + 112 + 4 * 8
}

/// Where the certificate table is, and its size.
fn table(data: &[u8]) -> (usize, usize) {
    let entry = security_entry(data);
    (u32_at(data, entry), u32_at(data, entry + 4))
}

fn passes(report: &Report) -> bool {
    report.signed() && report.authenticode.iter().all(|s| s.status == Status::Pass)
}

/// Whether `data` isn't valid, whatever else is said of it.
fn rejected(data: &[u8]) -> bool {
    of_file(data, &roots()).is_ok_and(|r| {
        r.signed()
            && r.authenticode
                .iter()
                .any(|s| matches!(s.status, Status::Fail | Status::Unknown))
    })
}

fn summaries(data: &[u8]) -> Vec<String> {
    let report = of_file(data, &roots()).unwrap();
    report.authenticode.into_iter().map(|s| s.summary).collect()
}

#[test]
fn the_files_are_valid_as_they_are() {
    let data = testdata("signature/signed-ecdsa.exe");
    assert!(passes(&of_file(&data, &roots()).unwrap()));
    let report = of_file(&testdata("signature/signed.exe"), &roots()).unwrap();
    let statuses: Vec<Status> = report.authenticode.iter().map(|s| s.status).collect();
    assert_eq!(statuses, [Status::Warn, Status::Pass]);
}

/// Every byte outside the certificates is signed, but the checksum's and
/// the certificate table's directory entry's.
#[test]
fn every_byte_of_the_file_is_signed() {
    let data = testdata("signature/signed-ecdsa.exe");
    let (start, _) = table(&data);
    let entry = security_entry(&data);
    let checksum = u32_at(&data, 0x3C) + 24 + 64;
    // (Not the table's place: moved, there is no certificate there.)
    let steps = (0..0x400).chain((0x400..start).step_by(509));
    for at in steps.filter(|&at| !(checksum..checksum + 4).contains(&at)) {
        let mut changed = data.clone();
        changed[at] ^= 0x01;
        let report = of_file(&changed, &roots());
        assert!(
            !report.as_ref().is_ok_and(passes),
            "{at:#x} (the entry is at {entry:#x}): {report:?}"
        );
    }
    // And appended to it.
    let mut longer = data.clone();
    longer.extend([0; 8]);
    assert!(rejected(&longer), "{:?}", summaries(&longer));
}

/// A byte of the signature changed: what is signed no longer checks, and
/// what isn't signed is all that may change.
#[test]
fn every_byte_of_the_signature_matters() {
    let data = testdata("signature/signed-ecdsa.exe");
    let (start, size) = table(&data);
    let trusted = roots();
    let mut unsigned = Vec::new();
    for at in start..start + size {
        for bit in [0x01, 0x80] {
            let mut changed = data.clone();
            changed[at] ^= bit;
            if of_file(&changed, &trusted).is_ok_and(|r| passes(&r)) {
                unsigned.push(at - start);
            }
        }
    }
    unsigned.dedup();
    // The certificate's revision (2 bytes), the versions of the structures,
    // and the algorithm that is said again beside each hash.
    assert!(unsigned.len() <= 24, "{} {unsigned:x?}", unsigned.len());
}

/// The whole of a file with two signatures, a byte in 13 at a time.
#[test]
fn altered_nested_signatures_end() {
    let data = testdata("signature/signed.exe");
    let (start, size) = table(&data);
    let trusted = roots();
    for at in (start..start + size).step_by(13) {
        let mut changed = data.clone();
        changed[at] = changed[at].wrapping_add(0x55);
        let _ = of_file(&changed, &trusted);
    }
}

#[test]
fn cut_short() {
    let data = testdata("signature/signed-ecdsa.exe");
    let (start, size) = table(&data);
    for len in (start..start + size).step_by(37) {
        // The end of the file is gone, but it says it is signed.
        assert!(rejected(&data[..len]), "{len:#x}");
    }
    // Its headers, and what is before.
    for len in 0..0x400 {
        assert!(!of_file(&data[..len], &roots()).is_ok_and(|r| passes(&r)));
    }
    // A table that says it is shorter than its certificate.
    for less in [8, 16, size - 8, size - 1] {
        let mut changed = data.clone();
        put_u32(&mut changed, security_entry(&data) + 4, size - less);
        assert!(rejected(&changed), "{less}");
    }
}

#[test]
fn a_certificate_table_that_lies_elsewhere() {
    let data = testdata("signature/signed-ecdsa.exe");
    let (start, size) = table(&data);
    let entry = security_entry(&data);
    // Past the end; all of memory; at the start.
    for (at, n) in [
        (data.len(), 8),
        (0xFFFF_FFF8, 0xFFFF_FFFF),
        (start, 0xFFFF_FFFF),
        (0, size),
        (0, data.len()),
        (0x200, size),
    ] {
        let mut changed = data.clone();
        put_u32(&mut changed, entry, at);
        put_u32(&mut changed, entry + 4, n);
        assert!(rejected(&changed), "{at:#x} {n:#x}");
    }
}

/// A section whose contents are in the certificate table: no hash covers
/// that table, so they could be anything.
#[test]
fn a_section_in_the_certificate_table() {
    let mut data = testdata("signature/signed-ecdsa.exe");
    let (start, size) = table(&data);
    let pe = u32_at(&data, 0x3C);
    let sections = pe + 24 + usize::from(u16::from_le_bytes([data[pe + 20], data[pe + 21]]));
    put_u32(&mut data, sections + 16, size);
    put_u32(&mut data, sections + 20, start);
    let said = summaries(&data);
    assert!(said[0].contains("lies over the section .text"), "{said:?}");
    assert!(rejected(&data));
}

/// More in the table than its certificates: no signature covers it.
#[test]
fn a_certificate_table_with_more_in_it() {
    let mut data = testdata("signature/signed-ecdsa.exe");
    let (_, size) = table(&data);
    let entry = security_entry(&data);
    data.extend(*b"anything");
    put_u32(&mut data, entry + 4, size + 8);
    let said = summaries(&data);
    assert!(said[0].contains("more than its certificates"), "{said:?}");
    // One of no length, at which reading ends.
    let end = data.len();
    data[end - 8..].fill(0);
    data[end - 1] = 1;
    assert!(rejected(&data));
}

//! An image the linker signed ad hoc (testdata/macho/oso), altered. No
//! signature like it is ever valid (no one vouches for it): what it says
//! unaltered is a warning, and altered it must fail.

use turbonop_signature::{CodeSignature, Roots, Status, of_file};

use crate::{put_u32_be, testdata, u32_at};

fn image() -> Vec<u8> {
    testdata("macho/oso/oso-arm64")
}

/// Where the signature is, and its size.
fn signature(data: &[u8]) -> (usize, usize) {
    let mut at = 32;
    for _ in 0..u32_at(data, 16) {
        if u32_at(data, at) == 0x1D {
            return (u32_at(data, at + 8), u32_at(data, at + 12));
        }
        at += u32_at(data, at + 4);
    }
    panic!("no signature");
}

/// Where the (one) code directory is.
fn directory(data: &[u8]) -> usize {
    let (at, _) = signature(data);
    at + u32::from_be_bytes(data[at + 16..at + 20].try_into().unwrap()) as usize
}

fn read(data: &[u8]) -> CodeSignature {
    let mut report = of_file(data, &Roots::default()).unwrap();
    assert_eq!(report.apple.len(), 1);
    report.apple.remove(0)
}

#[test]
fn unaltered_it_is_ad_hoc() {
    let s = read(&image());
    assert_eq!(s.status, Status::Warn);
    assert!(s.adhoc);
}

#[test]
fn every_page_is_signed() {
    let data = image();
    let (start, _) = signature(&data);
    // (Its header stays readable from 0x20 on; the commands' own bytes are
    // tried too, and may leave no signature to find.)
    for at in (0x20..start).step_by(211) {
        let mut changed = data.clone();
        changed[at] ^= 0x10;
        let Ok(report) = of_file(&changed, &Roots::default()) else {
            continue;
        };
        assert!(
            report.apple.iter().all(|s| s.status == Status::Fail),
            "{at:#x}: {:?}",
            report.apple
        );
    }
}

/// Every byte of the signature, and every place it can be cut: never
/// valid, and never a panic.
#[test]
fn altered_signatures_are_never_valid() {
    let data = image();
    let (start, size) = signature(&data);
    for at in start..start + size {
        for bit in [0x01, 0x80, 0xFF] {
            let mut changed = data.clone();
            changed[at] ^= bit;
            assert_ne!(read(&changed).status, Status::Pass, "{at:#x}");
        }
    }
    for len in start..start + size {
        let s = read(&data[..len]);
        assert_eq!(s.status, Status::Fail, "{len:#x}: {}", s.summary);
    }
}

/// What says how the pages are hashed, altered so that less (or nothing)
/// is compared.
#[test]
fn hashes_that_compare_nothing() {
    let data = image();
    let cd = directory(&data);
    // Of no bytes, and of a few; with a page changed.
    for size in [0, 1, 4, 20, 31, 33, 255] {
        let mut changed = data.clone();
        changed[cd + 36] = size;
        changed[0x4100] ^= 0xFF;
        let s = read(&changed);
        assert_eq!(s.status, Status::Fail, "{size}: {}", s.summary);
    }
    // Of kinds there are none of: not checked, so not said to be unchanged.
    for kind in [0, 5, 0xFF] {
        let mut changed = data.clone();
        changed[cd + 37] = kind;
        let s = read(&changed);
        assert_eq!(s.status, Status::Unknown, "{kind}: {}", s.summary);
    }
    // Of kinds that are, but not these.
    for kind in [1, 3, 4] {
        let mut changed = data.clone();
        changed[cd + 37] = kind;
        assert_eq!(read(&changed).status, Status::Fail, "{kind}");
    }
}

/// A signature of only the start of the file.
#[test]
fn code_left_unsigned() {
    let data = image();
    let cd = directory(&data);
    let pages = u32::from_be_bytes(data[cd + 28..cd + 32].try_into().unwrap()) as usize;
    assert!(pages > 1);
    let mut changed = data.clone();
    put_u32_be(&mut changed, cd + 28, pages - 1);
    put_u32_be(&mut changed, cd + 32, (pages - 1) << data[cd + 39]);
    let s = read(&changed);
    assert_eq!(s.status, Status::Fail);
    assert!(s.summary.contains("aren't signed"), "{}", s.summary);
}

/// Parts that overlap, are of one kind, or lie outside the signature.
#[test]
fn parts_that_overlap() {
    let data = image();
    let (start, size) = signature(&data);
    let cd = directory(&data);
    // (A second part, over the first's entry: there is no room for its own.)
    let said = |changed: &[u8]| {
        let s = read(changed);
        assert_eq!(s.status, Status::Fail, "{}", s.summary);
        s.summary
    };
    let mut changed = data.clone();
    put_u32_be(&mut changed, start + 8, 2);
    said(&changed);
    // The directory over the list of parts.
    let mut changed = data.clone();
    put_u32_be(&mut changed, start + 16, 8);
    said(&changed);
    // Past the end, and longer than there is.
    let mut changed = data.clone();
    put_u32_be(&mut changed, start + 16, size);
    assert!(said(&changed).contains("outside"));
    let mut changed = data.clone();
    put_u32_be(&mut changed, cd + 4, 0xFFFF_FFFF);
    assert!(said(&changed).contains("outside"));
    // More parts than there can be.
    let mut changed = data.clone();
    put_u32_be(&mut changed, start + 8, 0xFFFF_FFFF);
    said(&changed);
    // The whole longer than its space.
    let mut changed = data;
    put_u32_be(&mut changed, start + 4, size + 1);
    said(&changed);
}

/// Not ad hoc, by its flags, with no one's signature.
#[test]
fn a_signature_by_no_one() {
    let mut data = image();
    let cd = directory(&data);
    data[cd + 15] &= !0x2;
    let s = read(&data);
    assert_eq!(s.status, Status::Fail);
    assert!(s.summary.contains("no CMS signature"), "{}", s.summary);
}

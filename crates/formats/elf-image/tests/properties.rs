//! GNU properties, as a loader reads them: over the dependency test's
//! images (tools/deps/build.py).

use turbonop_global_alloc as _;

use turbonop_elf::gnu_property::{
    AARCH64_FEATURE_BTI, AARCH64_FEATURE_GCS, AARCH64_FEATURE_PAC, X86_FEATURE_IBT,
    X86_FEATURE_SHSTK, X86_ISA_V3,
};
use turbonop_elf::{GnuProperties, SegmentType};
use turbonop_elf_image::ImageFile;

fn bytes(name: &str) -> Vec<u8> {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../../testdata/deps/process/elf")
        .join(name);
    std::fs::read(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()))
}

#[test]
fn properties() {
    let of = |name: &str| ImageFile::parse(&bytes(name)).unwrap().gnu_properties();
    let clean = of("clean");
    assert!(clean.has(X86_FEATURE_IBT | X86_FEATURE_SHSTK));
    assert_eq!(clean.isa_needed, None);
    // (In a note segment only: it has no features, so no property segment.)
    let old = of("lib/libold.so");
    assert_eq!((old.features, old.isa_needed), (None, Some(X86_ISA_V3)));
    assert!(!old.has(X86_FEATURE_SHSTK));
    let arm = of("arm64/main");
    assert!(arm.has(AARCH64_FEATURE_BTI | AARCH64_FEATURE_PAC | AARCH64_FEATURE_GCS));
    assert_eq!(of("arm64/libplain.so"), GnuProperties::default());
}

/// A property's length and the note's, damaged: no panic, whatever is read.
#[test]
fn damaged() {
    let good = bytes("clean");
    let image = ImageFile::parse(&good).unwrap();
    let note = image
        .segments()
        .iter()
        .find(|s| s.kind == SegmentType::GNU_PROPERTY)
        .unwrap();
    let start = usize::try_from(note.offset).unwrap();
    for at in start..start + usize::try_from(note.filesz).unwrap() {
        for value in [0, 1, 0x7F, 0xFF] {
            let mut bad = good.clone();
            bad[at] = value;
            let _ = ImageFile::parse(&bad).unwrap().gnu_properties();
        }
    }
}

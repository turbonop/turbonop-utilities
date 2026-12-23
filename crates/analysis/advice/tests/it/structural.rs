//! Recommendations from an image's structure alone.

use std::path::PathBuf;

use turbonop_elf_image::ImageFile as Elf;

fn fixture(name: &str) -> Vec<u8> {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../../testdata/elf")
        .join(name);
    std::fs::read(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()))
}

/// Structural recommendations: RELR, as lld would encode it (the same
/// object linked with -z pack-relative-relocs has exactly that table), and
/// .hash beside .gnu.hash.
#[test]
fn structural_recommendations() {
    use turbonop_advice::recommend::{relr_size, structural};
    let rela = fixture("relr-rela.so");
    let relr = fixture("relr.so");
    let packed = Elf::parse(&relr).unwrap();
    let table = packed
        .sections()
        .iter()
        .find(|s| s.kind == turbonop_elf::SectionType::RELR)
        .unwrap();
    let image = turbonop_image::AnyImage::parse(&rela).unwrap();
    let recs = structural(&image);
    let r = recs
        .iter()
        .find(|r| r.advice.contains("pack-relative-relocs"));
    // (A small fixture: its saving may be under the minimum; the table's
    // size is what is checked.)
    let elf = Elf::parse(&rela).unwrap();
    let mut offsets: Vec<u64> = elf
        .sections()
        .iter()
        .filter(|s| s.kind == turbonop_elf::SectionType::RELA)
        .flat_map(|s| elf.relocations_in(s))
        .filter(|r| r.kind == turbonop_elf::relocation::x86_64::R_X86_64_RELATIVE)
        .map(|r| r.offset)
        .collect();
    offsets.sort_unstable();
    assert_eq!(relr_size(&offsets, 8), table.size, "{r:?} {offsets:x?}");
    // Already packed: nothing to recommend.
    let image = turbonop_image::AnyImage::parse(&relr).unwrap();
    assert!(
        !structural(&image)
            .iter()
            .any(|r| r.advice.contains("pack-relative-relocs"))
    );
    // RELR's encoding: one address entry and a bitmap for 63 more words.
    assert_eq!(relr_size(&[0x1000], 8), 8);
    assert_eq!(relr_size(&[0x1000, 0x1008, 0x1010], 8), 16);
    // The bitmap's last word, and the one past it (a new address).
    assert_eq!(relr_size(&[0x1000, 0x1000 + 63 * 8], 8), 16);
    assert_eq!(relr_size(&[0x1000, 0x1000 + 64 * 8], 8), 16);
    // A second bitmap: words past the first's, within the next's.
    assert_eq!(relr_size(&[0x1000, 0x1008, 0x1000 + 64 * 8], 8), 24);
    assert_eq!(relr_size(&[0x1000, 0x9000], 8), 16);
    // Both hash tables.
    let both = fixture("libversions.so");
    let image = turbonop_image::AnyImage::parse(&both).unwrap();
    let hash = *Elf::parse(&both)
        .unwrap()
        .sections()
        .iter()
        .find(|s| s.kind == turbonop_elf::SectionType::HASH)
        .unwrap();
    let recs = structural(&image);
    let h = recs.iter().find(|r| r.advice.contains("--hash-style=gnu"));
    assert!(
        hash.size < turbonop_advice::recommend::MIN_SAVING
            || h.is_some_and(|h| h.saving == hash.size),
        "{recs:?}"
    );
}

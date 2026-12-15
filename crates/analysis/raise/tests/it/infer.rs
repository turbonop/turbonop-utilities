//! Images raised without their FIXUP streams (raising-images tiers B and
//! C): references inferred from the image (and its PDB's symbols, in tier
//! B), unprovable data pinned, lowered back byte for byte, and scored
//! against tier A's references from the FIXUP stream.

use turbonop_raise::pe::{self, Confidence, Tier};

use super::pe::{IMAGES, THUNK_IMAGES, read};

/// Tiers B and C lower every image to itself.
#[test]
fn inferred_images_lower_to_themselves() {
    for &(image, pdb) in IMAGES.iter().chain(THUNK_IMAGES) {
        let data = read(image);
        let pdb_data = read(pdb);
        let pdb = turbonop_pdb::Pdb::parse(&pdb_data).unwrap();
        let debug = pe::Debug::read(&pdb).unwrap();
        for debug in [Some(&debug), None] {
            let inference = pe::infer(&data, debug).unwrap_or_else(|e| panic!("{image}: {e}"));
            let tier = inference.tier;
            assert_eq!(tier, if debug.is_some() { Tier::B } else { Tier::C });
            let module = pe::raise_inferred(&data, &inference)
                .unwrap_or_else(|e| panic!("{image} {tier:?}: {e}"));
            let lowered = pe::lower(&module).unwrap_or_else(|e| panic!("{image} {tier:?}: {e}"));
            assert!(
                lowered.image == data,
                "{image} {tier:?}: lowered differently"
            );
        }
    }
}

/// Scored against tier A: what tier B calls certain names tier A's place;
/// no reference of tier A's is missed or named wrong, and none is made up,
/// on x64 (its thread-locals' `SECREL` operands included) and ARM64 (its
/// `ADRP` pairs far apart and across blocks, its thread-locals, and its
/// range-extension thunks, each branch through one naming the thunk's
/// target as tier A does).
#[test]
fn inferred_references_score() {
    for &(image, pdb) in IMAGES.iter().chain(THUNK_IMAGES) {
        let data = read(image);
        let pdb_data = read(pdb);
        let pdb = turbonop_pdb::Pdb::parse(&pdb_data).unwrap();
        let debug = pe::Debug::read(&pdb).unwrap();
        let truth = pe::references(&data, &debug).unwrap();
        for (tier, debug) in [(Tier::B, Some(&debug)), (Tier::C, None)] {
            let inference = pe::infer(&data, debug).unwrap();
            let score = pe::score(&data, &truth, &inference).unwrap();
            let found: u64 = score.lines.iter().map(|l| l.same + l.same_place).sum();
            let missed: u64 = score.lines.iter().map(|l| l.missed).sum();
            let wrong: u64 = score.lines.iter().map(|l| l.wrong).sum();
            let total = truth.len() as u64;
            assert!(
                found * 100 >= total * 89,
                "{image} {tier:?}: found {found} of {total}"
            );
            assert_eq!(missed, 0, "{image} {tier:?}: missed");
            assert_eq!(wrong, 0, "{image} {tier:?}: wrong");
            assert!(
                score.false_positives.is_empty(),
                "{image} {tier:?}: {:?}",
                score.false_positives
            );
            if tier == Tier::B {
                assert!(
                    found * 100 >= total * 97,
                    "{image} {tier:?}: found {found} of {total}"
                );
                for &(confidence, n, right) in &score.by_confidence {
                    if confidence == Confidence::Certain {
                        assert_eq!(n, right, "{image}: certain but not tier A's place");
                    }
                }
            }
        }
    }
}

/// `data` with its `DIR64` fields' values changed by `change`, its base
/// set to `base` (if given), and its checksum made again (if it had one).
fn edited(data: &[u8], base: Option<u64>, change: impl Fn(u32, u64) -> u64) -> Vec<u8> {
    use turbonop_pe_image::{ImageFile, model, relocation::base_relocation_type};
    let file = ImageFile::parse(data).unwrap();
    let mut out = data.to_vec();
    let old_base = file.optional_header().image_base().0;
    for r in file.base_relocations() {
        if r.kind != base_relocation_type::DIR64 {
            continue;
        }
        let at = usize::try_from(file.rva_to_offset(r.rva).unwrap()).unwrap();
        let v = u64::from_le_bytes(out[at..at + 8].try_into().unwrap());
        out[at..at + 8].copy_from_slice(&change(r.rva.get(), v).to_le_bytes());
    }
    let at = model::Image::parse(&out).unwrap().checksum_offset();
    let optional = at - 64;
    if let Some(base) = base {
        assert_eq!(
            u64::from_le_bytes(out[optional + 24..optional + 32].try_into().unwrap()),
            old_base
        );
        out[optional + 24..optional + 32].copy_from_slice(&base.to_le_bytes());
    }
    if out[at..at + 4] != [0; 4] {
        let sum = model::checksum(&out, at);
        out[at..at + 4].copy_from_slice(&sum.to_le_bytes());
    }
    out
}

/// Tier C lowers `data` to itself.
fn lowers_to_itself(data: &[u8], what: &str) {
    let inference = pe::infer(data, None).unwrap_or_else(|e| panic!("{what}: {e}"));
    let module = pe::raise_inferred(data, &inference).unwrap_or_else(|e| panic!("{what}: {e}"));
    let lowered = pe::lower(&module).unwrap_or_else(|e| panic!("{what}: {e}"));
    assert!(lowered.image == data, "{what}: lowered differently");
}

/// An image based above 2^63 (a kernel's), and absolute values outside the
/// image that the loader relocates all the same (a far pointer's selector
/// above a 32-bit offset; a value a program offsets by a constant), raise
/// in tier C and lower to themselves.
#[test]
fn odd_absolute_values_lower_to_themselves() {
    let data = read("fixup/fixup-x64.exe");
    let file = turbonop_pe_image::ImageFile::parse(&data).unwrap();
    let base = file.optional_header().image_base().0;
    let kernel = 0xFFFF_F800_0000_0000u64;
    let rebased = edited(&data, Some(kernel), |_, v| v - base + kernel);
    lowers_to_itself(&rebased, "rebased above 2^63");
    let sites: Vec<u32> = file
        .base_relocations()
        .filter(|r| r.kind == turbonop_pe_image::relocation::base_relocation_type::DIR64)
        .map(|r| r.rva.get())
        .collect();
    let (far, offset) = (sites[0], sites[sites.len() / 2]);
    let odd = edited(&data, None, |rva, v| {
        if rva == far {
            v + 0x33_0000_0000
        } else if rva == offset {
            v.wrapping_add(0x5050_5050_5050_5050)
        } else {
            v
        }
    });
    lowers_to_itself(&odd, "values outside the image");
}

/// A POGO group that ends before it starts (its size wraps past 4 GB to
/// a place in the image) doesn't overflow the raise's arithmetic (it
/// panicked in a debug build): the image raises in tier C, or is refused,
/// either way without a panic.
#[test]
fn a_pogo_group_ending_before_its_start_raises() {
    let mut data = read("raise-image/image.dll");
    let file = turbonop_pe_image::ImageFile::parse(&data).unwrap();
    let debug = file
        .data_directory(turbonop_pe_image::directory::DEBUG)
        .unwrap();
    let start = usize::try_from(
        file.rva_to_offset(turbonop_core::Rva(debug.virtual_address.get()))
            .unwrap(),
    )
    .unwrap();
    let word = |data: &[u8], at: usize| u32::from_le_bytes(data[at..at + 4].try_into().unwrap());
    let (pogo, size) = (0..debug.size.get() as usize / 28)
        .map(|i| start + 28 * i)
        .find(|&e| word(&data, e + 12) == turbonop_pe_image::debug_type::POGO)
        .map(|e| (word(&data, e + 24) as usize, word(&data, e + 16) as usize))
        .expect("a POGO entry");
    // A group after the first one's end: its size made to end there (a
    // piece's end, as a group's end is). (Each group: its start, its size,
    // its name and a 0, padded to 4 bytes; after the signature.)
    let mut at = pogo + 4;
    let first_end = word(&data, at).wrapping_add(word(&data, at + 4));
    let mut patched = false;
    while at + 8 < pogo + size {
        let rva = word(&data, at);
        if rva > first_end {
            data[at + 4..at + 8].copy_from_slice(&first_end.wrapping_sub(rva).to_le_bytes());
            patched = true;
            break;
        }
        let name = data[at + 8..].iter().position(|&b| b == 0).unwrap();
        at += (8 + name + 1).next_multiple_of(4);
    }
    assert!(patched);
    if let Ok(inference) = pe::infer(&data, None) {
        let _ = pe::raise_inferred(&data, &inference);
    }
}

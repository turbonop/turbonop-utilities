//! Images moved in tiers B and C (docs/raising-images.md, *Moving in tiers
//! B and C*): what inference can't account for pinned, the rest shuffled
//! around it.
//!
//! - **Pinned:** every piece of data is pinned, and lowered with every
//!   function in its order, the image is its own bytes.
//! - **Shuffled:** each function's blocks in a seeded order, every pinned
//!   piece keeps its RVA, the x64 and x86 images move functions, and the new image
//!   raises again (tier C) and lowers to the same bytes; what grew past
//!   room goes to the overflow section, in both tiers. In tier B the PDB
//!   is rewritten without a FIXUP stream (the old one is dropped: it names
//!   the old places), and the new image raises again with it.

use turbonop_raise::function::shuffle_placed;
use turbonop_raise::pe::{self, ImageFunctions, Trust};
use turbonop_raise::{Contents, SectionFormat};

use super::pe::{IMAGES, THUNK_IMAGES, X86_IMAGES, read};

/// The image `data` raised in tier C (or B, with `debug`) and lowered:
/// its bytes (`what` names it in a failure).
fn again(data: &[u8], debug: Option<&pe::Debug<'_>>, what: &str) -> Vec<u8> {
    let inference = pe::infer(data, debug).unwrap_or_else(|e| panic!("{what}: {e}"));
    let module = pe::raise_inferred(data, &inference).unwrap_or_else(|e| panic!("{what}: {e}"));
    pe::lower(&module)
        .unwrap_or_else(|e| panic!("{what}: {e}"))
        .image
}

#[test]
fn pinned_images_move() {
    // Pieces moved to the overflow section, in each tier.
    let mut overflowed = [0usize; 2];
    for &(image, pdb) in IMAGES.iter().chain(THUNK_IMAGES).chain(X86_IMAGES) {
        let data = read(image);
        let pdb_data = read(pdb);
        let parsed = turbonop_pdb::Pdb::parse(&pdb_data).unwrap();
        let debug = pe::Debug::read(&parsed).unwrap();
        let x64 = !image.contains("arm64");
        for (t, (tier, debug)) in [("B", Some(&debug)), ("C", None)].into_iter().enumerate() {
            // (What doesn't fit goes to a section of its own.)
            let overflow = true;
            let inference = pe::infer(&data, debug).unwrap();
            let mut module = pe::raise_inferred(&data, &inference)
                .unwrap_or_else(|e| panic!("{image} {tier}: {e}"));
            let pinning = pe::pin(&data, &inference, &mut module, Trust::Certain)
                .unwrap_or_else(|e| panic!("{image} {tier}: {e}"));
            for (k, s) in module.sections.iter().enumerate() {
                if !matches!(s.contents, Contents::Code(_)) {
                    assert!(pinning.is_pinned(k), "{image} {tier}: data not pinned");
                }
            }
            let modules = match debug {
                Some(_) => pe::read_modules(&parsed).unwrap(),
                None => Vec::new(),
            };
            let functions = ImageFunctions::new(module, &modules)
                .unwrap_or_else(|e| panic!("{image} {tier}: {e}"));
            let original = functions.lower_original().unwrap();
            assert!(original.image == data, "{image} {tier}: lowered as raised");
            let same = functions
                .lower_pinned(&functions.identity(), &original, overflow)
                .unwrap_or_else(|e| panic!("{image} {tier}: {e}"));
            assert!(same.image.image == data, "{image} {tier}: in order");
            let fm = &functions.functions;
            let placements = fm.placements().unwrap();
            let mut moved = 0;
            for seed in [1u64, 2] {
                let orders: Vec<Vec<usize>> = fm
                    .functions
                    .iter()
                    .zip(&placements)
                    .enumerate()
                    .map(|(k, (f, p))| {
                        shuffle_placed(f, p, seed.wrapping_mul(0x9E37_79B9) ^ k as u64)
                    })
                    .collect();
                let lowered = functions
                    .lower_pinned(&orders, &original, overflow)
                    .unwrap_or_else(|e| panic!("{image} {tier}, seed {seed}: {e}"));
                overflowed[t] += lowered.moved_out.len();
                moved += lowered
                    .functions
                    .lowered
                    .maps
                    .iter()
                    .filter(|m| m.is_some())
                    .count();
                for (k, s) in fm.module.sections[..functions.pieces].iter().enumerate() {
                    if let SectionFormat::Pe(p) = &s.format
                        && p.pinned
                    {
                        assert_eq!(
                            lowered.image.rvas[k], p.rva,
                            "{image} {tier}, seed {seed}: a pinned piece moved"
                        );
                    }
                }
                let bytes = &lowered.image.image;
                assert!(
                    again(bytes, None, &format!("{image} {tier}, seed {seed}")) == *bytes,
                    "{image} {tier}, seed {seed}: raised again, lowered differently"
                );
                if debug.is_some() {
                    let with = pe::with_pdb_functions(
                        &original,
                        &lowered.image,
                        &pdb_data,
                        None,
                        &lowered.functions.procedures,
                    )
                    .unwrap_or_else(|e| panic!("{image} {tier}, seed {seed}: {e}"));
                    let new_pdb = turbonop_pdb::Pdb::parse(&with.pdb).unwrap();
                    let new_debug = pe::Debug::read(&new_pdb).unwrap();
                    assert!(
                        new_debug.fixups.is_none(),
                        "{image} {tier}, seed {seed}: a FIXUP stream kept"
                    );
                    assert!(
                        again(
                            &with.image,
                            Some(&new_debug),
                            &format!("{image} {tier}, seed {seed}, with its PDB")
                        ) == with.image,
                        "{image} {tier}, seed {seed}: raised again with its PDB"
                    );
                }
            }
            if x64 {
                assert!(moved > 10, "{image} {tier}: {moved} functions moved");
            }
        }
    }
    assert!(
        overflowed.iter().all(|&n| n > 0),
        "pieces moved to the overflow section, tiers B and C: {overflowed:?}"
    );
}

/// x86 in tier C, an image with the static CRT's switch tables in its code
/// and more code after them: moved with seeds 1 to 3, every seed lowers
/// (where pieces that shrank move what follows them on past a pinned
/// piece, they take their old sizes too), and no direct call or jump
/// left where it was still names the place a moved piece left (a table's
/// span once ran on over the code after it, whose calls then named no
/// reference), and the image raises again to itself.
#[test]
fn x86_calls_follow_moved_code() {
    use turbonop_pe_image::model;
    let data = read("raise-image/seh-x86.exe");
    let image = model::Image::parse(&data).unwrap();
    let code: Vec<(u32, u32, u32)> = image
        .sections
        .iter()
        .filter(|s| s.characteristics & turbonop_coff::section_characteristics::MEM_EXECUTE != 0)
        .map(|s| {
            (
                s.virtual_address,
                s.virtual_address + s.extent(),
                s.pointer_to_raw_data,
            )
        })
        .collect();
    let mut inference = pe::infer(&data, None).unwrap();
    let (functions, _) = pe::raise_for_moving(&data, &mut inference, &[], Trust::Certain).unwrap();
    let original = functions.lower_original().unwrap();
    assert!(original.image == data, "lowered as raised");
    let fm = &functions.functions;
    let placements = fm.placements().unwrap();
    for seed in [1u64, 2, 3] {
        let orders: Vec<Vec<usize>> = fm
            .functions
            .iter()
            .zip(&placements)
            .enumerate()
            .map(|(k, (f, p))| shuffle_placed(f, p, seed.wrapping_mul(0x9E37_79B9) ^ k as u64))
            .collect();
        let lowered = functions
            .lower_pinned(&orders, &original, true)
            .unwrap_or_else(|e| panic!("seed {seed}: {e}"));
        let new = &lowered.image;
        // The pieces of code that moved: where each started, and where it
        // went.
        let moved: std::collections::BTreeMap<u32, u32> = (0..functions.pieces)
            .filter(|&k| matches!(fm.module.sections[k].contents, Contents::Code(_)))
            .filter(|&k| new.rvas[k] != original.rvas[k])
            .map(|k| (original.rvas[k], new.rvas[k]))
            .collect();
        assert!(
            moved.len() > 10,
            "seed {seed}: {} pieces moved",
            moved.len()
        );
        let file = turbonop_pe_image::ImageFile::parse(&new.image).unwrap();
        let mut stale = Vec::new();
        for &(start, end, _) in &code {
            let (Ok(old), Ok(now)) = (
                turbonop_pe_image::ImageFile::parse(&data)
                    .unwrap()
                    .bytes_at_rva(turbonop_core::Rva(start), end - start)
                    .map(<[u8]>::to_vec),
                file.bytes_at_rva(turbonop_core::Rva(start), end - start),
            ) else {
                continue;
            };
            for j in 0..old.len().min(now.len()).saturating_sub(5) {
                if !matches!(old[j], 0xE8 | 0xE9) || old[j..j + 5] != now[j..j + 5] {
                    continue;
                }
                let site = start + u32::try_from(j).unwrap();
                let rel = i32::from_le_bytes(old[j + 1..j + 5].try_into().unwrap());
                let target = i64::from(site) + 5 + i64::from(rel);
                if let Ok(target) = u32::try_from(target)
                    && moved.contains_key(&target)
                    && now.get((target - start) as usize) == Some(&0xCC)
                {
                    stale.push((site, target));
                }
            }
        }
        assert!(
            stale.is_empty(),
            "seed {seed}: calls left naming moved code: {stale:x?}"
        );
        assert!(
            again(&new.image, None, &format!("seh-x86.exe, seed {seed}")) == new.image,
            "seed {seed}: raised again, lowered differently"
        );
    }
}

/// Each piece of code of `module` (in an executable section) as an RVA
/// range, and whether `pinning` pins it.
fn code_pieces(
    module: &turbonop_raise::Module<'_>,
    pinning: &pe::Pinning,
) -> Vec<(u32, u32, bool)> {
    let turbonop_raise::FormatData::Pe(format) = &module.format else {
        return Vec::new();
    };
    let mut out: Vec<(u32, u32, bool)> = module
        .sections
        .iter()
        .enumerate()
        .filter_map(|(k, s)| {
            let SectionFormat::Pe(p) = &s.format else {
                return None;
            };
            let executable = format
                .image
                .sections
                .get(usize::from(p.output))
                .is_some_and(|o| o.characteristics & 0x2000_0020 != 0);
            (executable && !matches!(s.contents, Contents::Uninitialized(_)))
                .then(|| (p.rva, p.rva + p.size, pinning.is_pinned(k)))
        })
        .collect();
    out.sort_unstable();
    out
}

/// Tier B knows all tier C does and more (docs/raising-images.md, *Tier B
/// from tier C*): of the code tier C leaves free, tier B pins at most
/// 0.5% (alignment), and once lowered (seed 1), tier B leaves at least as
/// large a share of its code free to move as tier C.
#[test]
fn tier_b_leaves_free_what_tier_c_does() {
    for &(image, pdb) in IMAGES.iter().chain(THUNK_IMAGES).chain(X86_IMAGES) {
        let data = read(image);
        let pdb_data = read(pdb);
        let parsed = turbonop_pdb::Pdb::parse(&pdb_data).unwrap();
        let debug = pe::Debug::read(&parsed).unwrap();
        let modules = pe::read_modules(&parsed).unwrap();
        let mut tiers = Vec::new();
        for (tier, debug, modules) in [("B", Some(&debug), &modules[..]), ("C", None, &[][..])] {
            let mut inference = pe::infer(&data, debug).unwrap();
            let (functions, pinning) =
                pe::raise_for_moving(&data, &mut inference, modules, Trust::Certain)
                    .unwrap_or_else(|e| panic!("{image} {tier}: {e}"));
            let pieces = code_pieces(&functions.functions.module, &pinning);
            let original = functions.lower_original().unwrap();
            let fm = &functions.functions;
            let placements = fm.placements().unwrap();
            let orders: Vec<Vec<usize>> = fm
                .functions
                .iter()
                .zip(&placements)
                .enumerate()
                .map(|(k, (f, p))| shuffle_placed(f, p, 0x9E37_79B9 ^ k as u64))
                .collect();
            let units: Vec<usize> = fm
                .functions
                .iter()
                .zip(&placements)
                .map(|(f, p)| turbonop_raise::function::movable_units(f, p))
                .collect();
            let lowered = functions
                .lower_pinned(&orders, &original, true)
                .unwrap_or_else(|e| panic!("{image} {tier}: {e}"));
            let freedom = pe::freedom(&functions, &lowered, &units);
            tiers.push((pieces, freedom));
        }
        let [(b, b_free), (c, c_free)] = &tiers[..] else {
            unreachable!()
        };
        // Tier C's free bytes, as ranges: hardly any in a piece tier B
        // pins. (Tier B keeps what leads up to a contribution's first
        // function with it, an assembler's alignment, where tier C may
        // leave it with the function before.)
        let free: Vec<(u32, u32)> = c.iter().filter(|p| !p.2).map(|p| (p.0, p.1)).collect();
        let mut pinned_free = 0u64;
        for &(from, to, pinned) in b {
            if !pinned {
                continue;
            }
            let i = free.partition_point(|f| f.1 <= from);
            for f in free[i..].iter().take_while(|f| f.0 < to) {
                pinned_free += u64::from(f.1.min(to) - f.0.max(from));
            }
        }
        let code: u64 = c.iter().map(|p| u64::from(p.1 - p.0)).sum();
        assert!(
            pinned_free * 200 <= code,
            "{image}: tier B pins {pinned_free} bytes tier C leaves free, of {code}"
        );
        // (As shares: tier C may take for code what tier B knows is data.)
        assert!(
            u128::from(b_free.free_bytes) * u128::from(c_free.code_bytes)
                >= u128::from(c_free.free_bytes) * u128::from(b_free.code_bytes),
            "{image}: tier B leaves {} of {} bytes free, tier C {} of {}",
            b_free.free_bytes,
            b_free.code_bytes,
            c_free.free_bytes,
            c_free.code_bytes
        );
    }
}

/// Tables that would grow a pinned piece of data (an x64 record whose
/// epilogs moved, FH4's IP-to-state maps, an ARM64 record re-expressed
/// from packed unwind data) are written in the overflow section instead,
/// in tiers B and C, where it can be: no function is kept in order for
/// them, the image's every unwind record decodes, and the image raises
/// again to itself; without the overflow section they keep their
/// functions in order, as before.
#[test]
fn grown_tables_overflow() {
    use turbonop_core::Rva;
    use turbonop_pe_image::ImageFile;
    use turbonop_pe_image::exception::{Arm64Unwind, RuntimeFunction, X64Unwind};
    use turbonop_raise::function::KeepReason;
    let mut kept_without = 0;
    for &(image, pdb) in IMAGES {
        let data = read(image);
        let pdb_data = read(pdb);
        let parsed = turbonop_pdb::Pdb::parse(&pdb_data).unwrap();
        let debug = pe::Debug::read(&parsed).unwrap();
        for (tier, debug) in [("B", Some(&debug)), ("C", None)] {
            let mut inference = pe::infer(&data, debug).unwrap();
            let modules = match debug {
                Some(_) => pe::read_modules(&parsed).unwrap(),
                None => Vec::new(),
            };
            let (functions, _) =
                pe::raise_for_moving(&data, &mut inference, &modules, Trust::Certain)
                    .unwrap_or_else(|e| panic!("{image} {tier}: {e}"));
            let original = functions.lower_original().unwrap();
            let fm = &functions.functions;
            let placements = fm.placements().unwrap();
            for seed in [1u64, 2] {
                let orders: Vec<Vec<usize>> = fm
                    .functions
                    .iter()
                    .zip(&placements)
                    .enumerate()
                    .map(|(k, (f, p))| {
                        shuffle_placed(f, p, seed.wrapping_mul(0x9E37_79B9) ^ k as u64)
                    })
                    .collect();
                let what = format!("{image} {tier}, seed {seed}");
                let lowered = functions
                    .lower_pinned(&orders, &original, true)
                    .unwrap_or_else(|e| panic!("{what}: {e}"));
                assert!(
                    !lowered
                        .functions
                        .lowered
                        .kept
                        .iter()
                        .any(|k| k.reason == KeepReason::Pinned),
                    "{what}: a function kept for a table that would grow"
                );
                let bytes = &lowered.image.image;
                let file = ImageFile::parse(bytes).unwrap();
                for e in file.runtime_functions() {
                    match e.function {
                        RuntimeFunction::X64 { unwind, .. } => {
                            let head = file.bytes_at_rva(Rva(unwind.0), 4).unwrap();
                            // (The header, the codes, and what follows
                            // them: a chained function's 12 bytes, a
                            // handler's 4.)
                            let tail = match head[0] >> 3 {
                                f if f & 4 != 0 => 12,
                                f if f & 3 != 0 => 4,
                                _ => 0,
                            };
                            let size = 4 + u32::from(head[2]).div_ceil(2) * 4 + tail;
                            let record = file.bytes_at_rva(Rva(unwind.0), size).unwrap();
                            X64Unwind::decode(record)
                                .unwrap_or_else(|e| panic!("{what}: at {unwind:?}: {e:?}"));
                        }
                        RuntimeFunction::Arm { unwind, .. } if unwind & 3 == 0 => {
                            // (As much as its section holds, up to 4 KB.)
                            let full = (1..=1024)
                                .rev()
                                .find_map(|n| file.bytes_at_rva(Rva(unwind), 4 * n).ok())
                                .unwrap_or_else(|| panic!("{what}: a record at {unwind:#x}"));
                            let size = Arm64Unwind::size(full)
                                .unwrap_or_else(|| panic!("{what}: a record at {unwind:#x}"));
                            Arm64Unwind::decode(&full[..size])
                                .unwrap_or_else(|e| panic!("{what}: at {unwind:#x}: {e:?}"));
                        }
                        RuntimeFunction::Arm { .. } => {}
                    }
                }
                assert!(
                    again(bytes, None, &what) == *bytes,
                    "{what}: raised again, lowered differently"
                );
                let without = functions
                    .lower_pinned(&orders, &original, false)
                    .unwrap_or_else(|e| panic!("{what}: {e}"));
                kept_without += without
                    .functions
                    .lowered
                    .kept
                    .iter()
                    .filter(|k| k.reason == KeepReason::Pinned)
                    .count();
            }
        }
    }
    assert!(
        kept_without > 0,
        "no table would have grown pinned data: the test tests nothing"
    );
}

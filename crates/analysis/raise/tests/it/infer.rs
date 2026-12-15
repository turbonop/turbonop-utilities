//! Images raised without their FIXUP streams (raising-images tiers B and
//! C): references inferred from the image (and its PDB's symbols, in tier
//! B), unprovable data pinned, lowered back byte for byte, and scored
//! against tier A's references from the FIXUP stream.

use turbonop_raise::pe::{self, Confidence, Tier};

use super::pe::{IMAGES, THUNK_IMAGES, X86_IMAGES, read};

/// Tiers B and C lower every image to itself.
#[test]
fn inferred_images_lower_to_themselves() {
    for &(image, pdb) in IMAGES.iter().chain(THUNK_IMAGES).chain(X86_IMAGES) {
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
    for &(image, pdb) in IMAGES.iter().chain(THUNK_IMAGES).chain(X86_IMAGES) {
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

/// A POGO group that starts past the image (a resource-only language
/// image's `.rsrc$02`: a tool took the resources out and left the group)
/// is named from the image's last piece: the image raises in tier C and
/// lowers to itself (it was refused, its target in no piece).
#[test]
fn a_pogo_group_past_the_image_lowers_to_itself() {
    for image in ["raise-image/image.dll", "raise-image/fixup-x86.exe"] {
        let mut data = read(image);
        let file = turbonop_pe_image::ImageFile::parse(&data).unwrap();
        let size_of_image = turbonop_pe_image::model::Image::parse(&data)
            .unwrap()
            .headers
            .size_of_image;
        let debug = file
            .data_directory(turbonop_pe_image::directory::DEBUG)
            .unwrap();
        let start = usize::try_from(
            file.rva_to_offset(turbonop_core::Rva(debug.virtual_address.get()))
                .unwrap(),
        )
        .unwrap();
        let word =
            |data: &[u8], at: usize| u32::from_le_bytes(data[at..at + 4].try_into().unwrap());
        let (pogo, size) = (0..debug.size.get() as usize / 28)
            .map(|i| start + 28 * i)
            .find(|&e| word(&data, e + 12) == turbonop_pe_image::debug_type::POGO)
            .map(|e| (word(&data, e + 24) as usize, word(&data, e + 16) as usize))
            .expect("a POGO entry");
        // The last group (each: its start, its size, its name and a 0,
        // padded to 4 bytes; after the signature), moved past the image.
        let (mut at, mut last) = (pogo + 4, None);
        while at + 8 < pogo + size {
            last = Some(at);
            let name = data[at + 8..].iter().position(|&b| b == 0).unwrap();
            at += (8 + name + 1).next_multiple_of(4);
        }
        let last = last.expect("a POGO group");
        data[last..last + 4].copy_from_slice(&(size_of_image + 0x480).to_le_bytes());
        lowers_to_itself(&data, image);
    }
}

/// x86 in tier C (the image alone), on an image with the static CRT's
/// switch tables in its code and more code after them: every `call` or
/// `jmp` with a 32-bit displacement that leaves its piece, in the code the
/// flow of control reaches from the pieces' starts and from the places
/// absolute addresses name in code, has a record (a switch table's data
/// once ran on to the piece's end, over the code after it).
#[test]
fn x86_inferred_calls_leave_no_code_unread() {
    use std::collections::BTreeSet;
    use turbonop_isa::{FlowKind, Target};
    use turbonop_x86::{Mode, decode};
    let data = read("raise-image/seh-x86.exe");
    let file = turbonop_pe_image::ImageFile::parse(&data).unwrap();
    let image = turbonop_pe_image::model::Image::parse(&data).unwrap();
    let inference = pe::infer(&data, None).unwrap();
    let base = image.headers.image_base;
    let sections = &image.sections;
    // The pieces of code: start and end.
    let mut pieces: Vec<(u32, u32)> = inference
        .debug
        .contributions
        .iter()
        .filter(|c| c.characteristics & turbonop_coff::section_characteristics::CNT_CODE != 0)
        .map(|c| {
            let rva = sections[usize::from(c.section) - 1].virtual_address + c.offset;
            (rva, rva + c.size)
        })
        .collect();
    pieces.sort_unstable();
    let piece = |rva: u32| {
        let k = pieces.partition_point(|p| p.0 <= rva).checked_sub(1)?;
        (rva < pieces[k].1).then_some(k)
    };
    let sites: BTreeSet<u32> = file.base_relocations().map(|r| r.rva.get()).collect();
    let mut todo: Vec<u32> = pieces.iter().map(|p| p.0).collect();
    for &site in &sites {
        let b = file.bytes_at_rva(turbonop_core::Rva(site), 4).unwrap();
        let v = u64::from(u32::from_le_bytes(b.try_into().unwrap()));
        if let Some(v) = v.checked_sub(base).and_then(|v| u32::try_from(v).ok())
            && piece(v).is_some()
            && !sites.contains(&v)
        {
            todo.push(v);
        }
    }
    let records: BTreeSet<u32> = inference.inferred.iter().map(|i| i.record.site).collect();
    let (mut seen, mut missing, mut calls) = (BTreeSet::new(), Vec::new(), 0);
    while let Some(mut at) = todo.pop() {
        while seen.insert(at) && !sites.contains(&at) {
            let Some(k) = piece(at) else { break };
            let Ok(bytes) = file.bytes_at_rva(turbonop_core::Rva(at), pieces[k].1 - at) else {
                break;
            };
            let Ok(i) = decode(bytes, Mode::Bits32) else {
                break;
            };
            let n = u32::try_from(i.len()).unwrap();
            let flow = i.flow(u64::from(at));
            if let Target::Direct(t) = flow.target {
                let t = u32::try_from(t).unwrap();
                if n == 5 && matches!(bytes[0], 0xE8 | 0xE9) && piece(t) != Some(k) {
                    calls += 1;
                    if !records.contains(&(at + 1)) {
                        missing.push(at);
                    }
                }
                if piece(t).is_some() {
                    todo.push(t);
                }
            }
            if !flow.falls_through() || flow.kind == FlowKind::Trap {
                break;
            }
            at += n;
        }
    }
    assert!(calls > 500, "{calls} calls");
    assert!(missing.is_empty(), "calls without a record: {missing:x?}");
}

/// Tier B knows all tier C does (docs/raising-images.md, *Tier B from tier
/// C*): of tier A's references to code, each that tier C is certain of,
/// tier B is certain of too where it has a record there (where it has
/// none, the reference is inside a piece of its, decoded with it). (A
/// reference to data where one object's ends and the next's starts is
/// one of two in tier B, which knows the objects; tier C, which doesn't,
/// may call it certain. Data stays where it is: what moves is code.)
#[test]
fn tier_b_is_certain_where_tier_c_is() {
    for &(image, pdb) in IMAGES.iter().chain(THUNK_IMAGES).chain(X86_IMAGES) {
        let data = read(image);
        let pdb_data = read(pdb);
        let pdb = turbonop_pdb::Pdb::parse(&pdb_data).unwrap();
        let debug = pe::Debug::read(&pdb).unwrap();
        let truth: std::collections::BTreeSet<u32> = pe::references(&data, &debug)
            .unwrap()
            .iter()
            .map(|r| r.site)
            .collect();
        let b = pe::infer(&data, Some(&debug)).unwrap();
        let c = pe::infer(&data, None).unwrap();
        let image_model = turbonop_pe_image::model::Image::parse(&data).unwrap();
        let in_code = |rva: u32| {
            image_model.sections.iter().any(|s| {
                s.characteristics & turbonop_coff::section_characteristics::MEM_EXECUTE != 0
                    && rva >= s.virtual_address
                    && rva < s.virtual_address + s.extent()
            })
        };
        let uncertain_in_b: std::collections::BTreeSet<u32> = b
            .inferred
            .iter()
            .filter(|i| i.confidence != Confidence::Certain)
            .map(|i| i.record.site)
            .collect();
        let lost: Vec<u32> = c
            .inferred
            .iter()
            .filter(|i| {
                i.confidence == Confidence::Certain
                    && truth.contains(&i.record.site)
                    && in_code(i.record.target)
            })
            .map(|i| i.record.site)
            .filter(|site| uncertain_in_b.contains(site))
            .collect();
        assert!(
            lost.is_empty(),
            "{image}: certain in tier C, uncertain in tier B: {lost:x?}"
        );
    }
}

// LLVM's x64 jump tables (`pe::jump_table_shapes`): found where the code
// bounds the index, not where the bound may not hold.

/// The jump tables' shapes found in `code` at RVA 0x1000.
fn shapes(code: &[u8]) -> Vec<(usize, u32, u32)> {
    pe::jump_table_shapes(code, 0x1000)
}

#[test]
fn a_bounded_jump_table_is_found() {
    let code = [
        0x0F, 0xB6, 0x01, // movzx eax, byte ptr [rcx]
        0x48, 0x83, 0xF8, 0x03, // cmp rax, 3
        0x0F, 0x87, 0x10, 0x00, 0x00, 0x00, // ja +0x10
        0x48, 0x8D, 0x15, 0x00, 0x10, 0x00, 0x00, // lea rdx, [rip + 0x1000]
        0x48, 0x63, 0x04, 0x82, // movsxd rax, dword ptr [rdx + rax*4]
        0x48, 0x01, 0xD0, // add rax, rdx
        0xFF, 0xE0, // jmp rax
        0xC3, // ret
    ];
    // (The table: after the lea, 0x1000 on.)
    assert_eq!(shapes(&code), [(0x1B, 0x1000 + 0x14 + 0x1000, 4)]);
    // `jae`: N entries.
    let mut jae = code;
    jae[8] = 0x83;
    assert_eq!(shapes(&jae), [(0x1B, 0x2014, 3)]);
}

#[test]
fn a_jump_table_with_other_instructions_between_is_found() {
    let code = [
        0x41, 0x83, 0xF8, 0x0A, // cmp r8d, 10
        0x0F, 0x87, 0x1D, 0x00, 0x00, 0x00, // ja +0x1D (the ret)
        0x89, 0xD7, // mov edi, edx
        0xC1, 0xEF, 0x04, // shr edi, 4
        0x4C, 0x8D, 0x0D, 0x00, 0x20, 0x00, 0x00, // lea r9, [rip + 0x2000]
        0x4F, 0x63, 0x04, 0x81, // movsxd r8, dword ptr [r9 + r8*4]
        0x4D, 0x01, 0xC8, // add r8, r9
        0x48, 0x8D, 0x0D, 0x00, 0x00, 0x00, 0x00, // lea rcx, [rip]
        0x41, 0xFF, 0xE0, // jmp r8
        0xC3, // ret
    ];
    assert_eq!(shapes(&code), [(0x24, 0x1000 + 0x16 + 0x2000, 11)]);
    // `and index, 3`: four entries.
    let code = [
        0x83, 0xE0, 0x03, // and eax, 3
        0x48, 0x8D, 0x0D, 0x00, 0x10, 0x00, 0x00, // lea rcx, [rip + 0x1000]
        0x48, 0x63, 0x04, 0x81, // movsxd rax, dword ptr [rcx + rax*4]
        0x48, 0x01, 0xC8, // add rax, rcx
        0xFF, 0xE0, // jmp rax
    ];
    assert_eq!(shapes(&code), [(0x11, 0x200A, 4)]);
}

#[test]
fn a_jump_table_whose_bound_may_not_hold_is_not_found() {
    let bounded = [
        0x48, 0x83, 0xF8, 0x03, // cmp rax, 3
        0x0F, 0x87, 0x40, 0x00, 0x00, 0x00, // ja +0x40 (past the code)
        0x48, 0x8D, 0x15, 0x00, 0x10, 0x00, 0x00, // lea rdx, [rip + 0x1000]
        0x48, 0x63, 0x04, 0x82, // movsxd rax, dword ptr [rdx + rax*4]
        0x48, 0x01, 0xD0, // add rax, rdx
        0xFF, 0xE0, // jmp rax
    ];
    assert_eq!(shapes(&bounded).len(), 1);
    // The index written after its check.
    let mut written = bounded.to_vec();
    written.splice(10..10, [0x48, 0x89, 0xC8]); // mov rax, rcx
    assert_eq!(shapes(&written), []);
    // No check: nothing bounds the index.
    assert_eq!(shapes(&bounded[10..]), []);
    // A branch entering after the check.
    let mut entered = vec![0xEB, 0x0A]; // jmp +10 (to the lea)
    entered.extend_from_slice(&bounded);
    assert_eq!(shapes(&entered), []);
    // A call between: it may write what the shape needs.
    let mut called = bounded.to_vec();
    called.splice(21..21, [0xE8, 0, 0, 0, 0]); // call +0
    assert_eq!(shapes(&called), []);
}

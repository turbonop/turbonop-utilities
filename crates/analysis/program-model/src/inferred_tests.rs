//! The padding and ends by which x86's functions are told apart. (That the
//! functions found are the ones there are is tested on whole images:
//! `apps/hexcavator/tests/it/stripped.rs`.)

use super::*;

#[test]
fn padding_of_every_length() {
    // Each length as assemblers write it, up to nine bytes.
    let nops: [&[u8]; 9] = [
        &[0x90],
        &[0x66, 0x90],
        &[0x0F, 0x1F, 0x00],
        &[0x0F, 0x1F, 0x40, 0x00],
        &[0x0F, 0x1F, 0x44, 0x00, 0x00],
        &[0x66, 0x0F, 0x1F, 0x44, 0x00, 0x00],
        &[0x0F, 0x1F, 0x80, 0, 0, 0, 0],
        &[0x0F, 0x1F, 0x84, 0, 0, 0, 0, 0],
        &[0x66, 0x0F, 0x1F, 0x84, 0, 0, 0, 0, 0],
    ];
    for nop in nops {
        let mut code = vec![0xC3];
        code.extend_from_slice(nop);
        assert_eq!(x86_padding(&code), Some(nop.len()), "{nop:02x?}");
        assert!(ends_before_padding(&code), "{nop:02x?}");
    }
    assert_eq!(x86_padding(&[0xC3, 0xCC]), Some(1));
    // (No more than an instruction's longest, whatever is before.)
    assert_eq!(x86_padding(&[0x66; 40]), None);
    let mut long = vec![0x66; 40];
    long.push(0x90);
    assert_eq!(x86_padding(&long), Some(15));
    assert_eq!(x86_padding(&[]), None);
    assert_eq!(x86_padding(&[0xC3]), None);
}

#[test]
fn zeros_that_are_padding() {
    assert_eq!(before_zeros(&[0xC3, 0, 0, 0, 0, 0]), 1);
    // A jump 5 bytes on, its offset's zeros its own.
    assert_eq!(before_zeros(&[0xE9, 5, 0, 0, 0, 0, 0]), 5);
    assert_eq!(before_zeros(&[0xE8, 0, 1, 0, 0, 0, 0]), 5);
    assert_eq!(before_zeros(&[0x90, 0xC2, 8, 0, 0, 0, 0]), 4);
    // Too few to tell from an instruction's.
    assert_eq!(before_zeros(&[0xB8, 1, 0, 0, 0]), 5);
    assert_eq!(before_zeros(&[0; 8]), 0);
    assert_eq!(before_zeros(&[]), 0);
}

#[test]
fn what_a_function_can_follow() {
    // (With no padding, a jump, or `__fastfail`, too.)
    assert!(goes_no_further(&[0xE9, 1, 2, 3, 4]));
    assert!(goes_no_further(&[0xCD, 0x29]));
    assert!(!goes_no_further(&[0x31, 0xC0]));
    assert!(!goes_no_further(&[]));
    // A return, a jump, or a trap, then padding.
    assert!(ends_before_padding(&[0xC2, 8, 0, 0x90]));
    assert!(ends_before_padding(&[0xE9, 1, 2, 3, 4, 0x90, 0x90]));
    assert!(ends_before_padding(&[0xEB, 0x10, 0x66, 0x90]));
    assert!(ends_before_padding(&[0x0F, 0x0B, 0x90]));
    // An `int3` is never run to: whatever is before it doesn't return.
    assert!(ends_before_padding(&[0xE8, 1, 2, 3, 4, 0xCC]));
    // A loop aligned within a function is run to; and no padding, no end.
    assert!(!ends_before_padding(&[0x31, 0xC0, 0x66, 0x90]));
    assert!(!ends_before_padding(&[0x31, 0xC0, 0xC3]));
    assert!(!ends_before_padding(&[0x90]));
    assert!(!ends_before_padding(&[]));
}

/// Code at the top of the address space has no aligned place after it.
#[test]
fn aligned_places_end_with_the_address_space() {
    let places = |start, end| super::aligned_after(start, end).collect::<Vec<_>>();
    assert_eq!(places(0x1000, 0x1030), [0x1010, 0x1020]);
    assert_eq!(places(0x100F, 0x1011), [0x1010]);
    assert!(places(u64::MAX - 8, u64::MAX).is_empty());
    assert!(places(u64::MAX, u64::MAX).is_empty());
}

/// The functions found (where each starts and ends, from the first) in an x64
/// PE image whose code is `code`, and nothing else: entered at its start.
fn functions_of(code: &[u8]) -> Vec<(u64, u64)> {
    let file = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../../testdata/vtables/vtables-nortti-x64.exe"
    );
    let mut data = std::fs::read(file).unwrap();
    let number = |data: &[u8], at: usize| -> usize {
        u32::from_le_bytes(*data[at..].first_chunk().unwrap()) as usize
    };
    let header = number(&data, 0x3C) + 24;
    let first = header + (number(&data, header - 4) & 0xFFFF);
    // (Its first section's: in memory, and in the file.)
    let (start, size, held) = (
        number(&data, first + 12),
        number(&data, first + 16),
        number(&data, first + 20),
    );
    data[held..held + size].fill(0);
    data[held..held + code.len()].copy_from_slice(code);
    data[header + 16..][..4].copy_from_slice(&(start as u32).to_le_bytes());
    // (No tables of any kind.)
    data[header + 112..header + 240].fill(0);
    let image = AnyImage::parse(&data).unwrap();
    let start = start as u64;
    let section = Section {
        name: ".text".into(),
        addr: start,
        size: crate::Size {
            file: code.len() as u64,
            vm: code.len() as u64,
        },
        vm_padding: 0,
        characteristics: 0x6000_0020,
        flags: turbonop_image::SectionFlags(
            turbonop_image::SectionFlags::READ | turbonop_image::SectionFlags::EXECUTE,
        ),
    };
    functions(&image, &[section], &[], &[], Wanted::All)
        .into_iter()
        .map(|f| (f.start - start, f.end - start))
        .collect()
}

/// A linker's import thunks follow one another, with nothing between.
#[test]
fn import_thunks_in_a_row() {
    let thunk = [0xFF, 0x25, 0, 0x10, 0, 0];
    let mut code = vec![0xE8, 0x0B, 0, 0, 0, 0xC3];
    code.resize(16, 0xCC);
    for _ in 0..3 {
        code.extend(thunk);
    }
    let found = functions_of(&code);
    assert_eq!(found, [(0, 6), (16, 22), (22, 28), (28, 34)]);
}

/// So do its thunks that jump to functions, padded or not.
#[test]
fn thunks_in_a_row() {
    let to = |at: u8| [0xE9, 0u8.wrapping_sub(at + 5), 0xFF, 0xFF, 0xFF];
    let mut code = vec![0xE8, 0x0B, 0, 0, 0, 0xC3];
    code.resize(16, 0xCC);
    code.extend(to(16));
    code.extend([0x90; 3]);
    code.extend(to(24));
    code.extend(to(29));
    let found = functions_of(&code);
    assert_eq!(found, [(0, 6), (16, 21), (24, 29), (29, 34)]);
    // (A jump that code goes on after is no thunk.)
    assert_eq!(thunk_after_thunk(&[0xE9, 0, 0, 0, 0, 0x33, 0xC0]), None);
    assert_eq!(thunk_after_thunk(&[0xE9, 0, 0]), None);
}

/// Padding is no function, though something seems to refer to it; nor is a
/// jump table, whose entries are of the function before it.
#[test]
fn no_functions_of_padding_and_tables() {
    // call 14, in the padding; lea rax, [16]; ret.
    let mut code = vec![0xE8, 0x09, 0, 0, 0, 0x48, 0x8D, 0x05, 0x04, 0, 0, 0, 0xC3];
    code.resize(16, 0xCC);
    let table = [0x1005_u32, 0x100C, 0x1005, 0x100C];
    code.extend(table.iter().flat_map(|e| e.to_le_bytes()));
    let starts: Vec<u64> = functions_of(&code).iter().map(|f| f.0).collect();
    assert_eq!(starts, [0]);
}

/// A jump into the middle of what another function's code goes on to is of
/// data read as code: it splits nothing.
#[test]
fn a_jump_splits_no_function() {
    // call 16; jmp 18. And at 16: xor eax, eax; inc eax; ret.
    let mut code = vec![0xE8, 0x0B, 0, 0, 0, 0xEB, 0x0B];
    code.resize(16, 0xCC);
    code.extend([0x31, 0xC0, 0xFF, 0xC0, 0xC3]);
    assert_eq!(functions_of(&code), [(0, 7), (16, 21)]);
    // But after a return, it goes to another: 16 is ret; nop.
    code.truncate(16);
    code.extend([0xC3, 0x90, 0xFF, 0xC0, 0xC3]);
    assert_eq!(functions_of(&code), [(0, 7), (16, 17), (18, 21)]);
}

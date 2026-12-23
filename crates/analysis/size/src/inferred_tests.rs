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

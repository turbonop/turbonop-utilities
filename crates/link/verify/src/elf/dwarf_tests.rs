//! Line rows over ranges.

use super::*;

/// A row at `address` of sequence `sequence`, perhaps its end.
fn row(address: u64, end_sequence: bool, sequence: u64) -> (turbonop_dwarf::Row, u64) {
    (
        turbonop_dwarf::Row {
            address,
            line: 1,
            column: 0,
            file: 1,
            is_stmt: true,
            end_sequence,
            discarded: false,
            discriminator: 0,
            prologue_end: false,
            epilogue_begin: false,
        },
        sequence,
    )
}

fn addresses(rows: &[(turbonop_dwarf::Row, u64)], start: u64, length: u64) -> Vec<u64> {
    range_rows(rows, start, length).map(|r| r.address).collect()
}

#[test]
fn rows_over_a_range_leave_out_its_end_and_other_sequences_ends() {
    // Sequence 0 ends at 0x10, where sequence 1 starts; it ends at 0x20.
    let rows = [
        row(0x0, false, 0),
        row(0x8, false, 0),
        row(0x10, true, 0),
        row(0x10, false, 1),
        row(0x20, true, 1),
    ];
    assert_eq!(addresses(&rows, 0x10, 0x10), [0x10]);
    assert_eq!(addresses(&rows, 0x0, 0x10), [0x0, 0x8]);
    assert_eq!(addresses(&rows, 0x8, 0x10), [0x8, 0x10, 0x10]);
}

#[test]
fn a_range_running_past_2_to_the_64_is_read_without_overflow() {
    // A crafted `DW_AT_high_pc` (a length).
    let rows = [row(u64::MAX - 1, false, 0), row(u64::MAX, true, 0)];
    assert_eq!(addresses(&rows, u64::MAX - 1, 16), [u64::MAX - 1]);
}

/// An image of no sections.
struct Nowhere;

impl Addresses for Nowhere {
    fn section_kind(&self, _addr: u64) -> Option<bool> {
        None
    }
    fn name(&self, _addr: u64) -> Option<(&[u8], u32)> {
        None
    }
    fn render(&self, addr: u64) -> String {
        format!("{addr:#x}")
    }
}

/// A DWARF 4 unit of `count` unnamed pointer types, each to the next:
/// (`.debug_info`, `.debug_abbrev`).
fn pointer_chain(count: u32) -> (Vec<u8>, Vec<u8>) {
    // 1: a compile unit with children; 2: a pointer type, `DW_AT_type` by
    // `DW_FORM_ref4`.
    let mut abbrev = vec![1, DW_TAG_COMPILE_UNIT as u8, 1, 0, 0];
    abbrev.extend([2, DW_TAG_POINTER_TYPE as u8, 0]);
    abbrev.extend([DW_AT_TYPE as u8, DW_FORM_REF4 as u8, 0, 0, 0]);
    // The header (length, version, abbreviations' offset, address size),
    // the unit's DIE, each pointer's (5 bytes, its target the next), and
    // the end of the unit's children.
    const HEADER: u32 = 11;
    let mut info = Vec::new();
    info.extend((HEADER - 4 + 1 + 5 * count + 1).to_le_bytes());
    info.extend(4u16.to_le_bytes());
    info.extend(0u32.to_le_bytes());
    info.push(8);
    info.push(1);
    for k in 0..count {
        info.push(2);
        info.extend((HEADER + 1 + 5 * (k + 1)).to_le_bytes());
    }
    info.push(0);
    (info, abbrev)
}

#[test]
fn identities_through_a_crafted_chain_of_references_are_bounded() {
    let (info, abbrev) = pointer_chain(100_000);
    let mut sections = Sections::new(turbonop_core::Endian::Little);
    sections.set(b"info", &info);
    sections.set(b"abbrev", &abbrev);
    let mut cu = Cu::read(&Nowhere, sections, 0).unwrap();
    assert_eq!(cu.dies.len(), 100_001);
    // (Without a bound, deeper than any stack.)
    let first = cu.id(1);
    assert!(first != UNKNOWN && first != IN_PROGRESS);
    assert_eq!(cu.nesting, 0);
    // Two chains of different lengths differ, if not by much.
    let (info, abbrev) = pointer_chain(10);
    let mut sections = Sections::new(turbonop_core::Endian::Little);
    sections.set(b"info", &info);
    sections.set(b"abbrev", &abbrev);
    let mut short = Cu::read(&Nowhere, sections, 0).unwrap();
    assert_ne!(short.id(1), short.id(2));
}

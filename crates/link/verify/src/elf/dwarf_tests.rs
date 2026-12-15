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

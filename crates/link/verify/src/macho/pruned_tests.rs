//! Trees read from crafted DWARF.

use super::*;

/// A DWARF 4 unit of `depth` lexical blocks, each inside the one before:
/// (`.debug_info`, `.debug_abbrev`).
fn nested(depth: u32) -> (Vec<u8>, Vec<u8>) {
    // 1: a compile unit with children; 2: a lexical block with children.
    // Neither has attributes.
    let mut abbrev = vec![1, DW_TAG_COMPILE_UNIT as u8, 1, 0, 0];
    abbrev.extend([2, DW_TAG_LEXICAL_BLOCK as u8, 1, 0, 0, 0]);
    // The header (length, version, abbreviations' offset, address size),
    // the DIEs, and the ends of their children.
    let mut info = Vec::new();
    info.extend((7 + 2 * (depth + 1)).to_le_bytes());
    info.extend(4u16.to_le_bytes());
    info.extend(0u32.to_le_bytes());
    info.push(8);
    info.push(1);
    info.extend(std::iter::repeat_n(2, depth as usize));
    info.extend(std::iter::repeat_n(0, depth as usize + 1));
    (info, abbrev)
}

fn read(info: &[u8], abbrev: &[u8]) -> Option<usize> {
    let mut s = Sections::new(turbonop_core::Endian::Little);
    s.set(b"info", info);
    s.set(b"abbrev", abbrev);
    tree_in(s).map(|t| t.dies.len())
}

#[test]
fn a_tree_nested_past_the_limit_doesnt_read() {
    let (info, abbrev) = nested(10);
    assert_eq!(read(&info, &abbrev), Some(11));
    let (info, abbrev) = nested(MAX_DEPTH as u32 - 1);
    assert_eq!(read(&info, &abbrev), Some(MAX_DEPTH));
    // (Its comparison would recurse that deep.)
    let (info, abbrev) = nested(100_000);
    assert_eq!(read(&info, &abbrev), None);
}

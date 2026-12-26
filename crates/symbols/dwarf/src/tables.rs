//! The tables that say what a unit holds: address ranges
//! (`.debug_aranges`), and names (`.debug_pubnames`, `.debug_pubtypes`);
//! and what an offset table's header says of a unit's part.

use alloc::vec::Vec;

use turbonop_core::Endian;

use crate::Reader;

/// A DWARF 5 per-unit table (`.debug_str_offsets`, `.debug_addr`,
/// `.debug_rnglists`, `.debug_loclists`) whose entries start at `base`:
/// the extent of its contribution, header included. `header` is the
/// header's size after the initial length (4 for string offsets and
/// addresses, 8 for range and location lists).
pub fn contribution(data: &[u8], base: u64, header: u64, endian: Endian) -> Option<(u64, u64)> {
    for (len_size, dwarf64) in [(4u64, false), (12, true)] {
        let Some(start) = base.checked_sub(header + len_size) else {
            continue;
        };
        let mut r = Reader::new(data, usize::try_from(start).ok()?, endian);
        if let Some((_, end, d64)) = r.initial_length()
            && d64 == dwarf64
        {
            return Some((start, end as u64 - start));
        }
    }
    None
}

/// One `.debug_aranges` set entry.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ArangeEntry {
    /// The unit it describes, by its `.debug_info` offset.
    pub info_offset: u64,
    pub address: u64,
    pub length: u64,
    pub address_size: u8,
    /// Where the entry lies in `.debug_aranges`.
    pub offset: u64,
    pub size: u64,
}

/// The entries of `.debug_aranges`.
pub fn aranges(data: &[u8], endian: Endian) -> Vec<ArangeEntry> {
    let mut out = Vec::new();
    let mut pos = 0usize;
    while pos < data.len() {
        let mut r = Reader::new(data, pos, endian);
        let Some((_, end, dwarf64)) = r.initial_length() else {
            break;
        };
        r.data = &data[..end];
        let (Some(_version), Some(info_offset), Some(address_size), Some(segment)) =
            (r.uint(2), r.offset(dwarf64), r.u8(), r.u8())
        else {
            break;
        };
        pos = end;
        if segment != 0 || (address_size != 4 && address_size != 8) {
            continue;
        }
        // The first entry is aligned to twice the address size.
        let align = 2 * usize::from(address_size);
        r.pos = r.pos.next_multiple_of(align);
        let n = usize::from(address_size);
        while r.pos + 2 * n <= end {
            let at = r.pos;
            let (Some(address), Some(length)) = (r.uint(n), r.uint(n)) else {
                break;
            };
            if address == 0 && length == 0 {
                break;
            }
            out.push(ArangeEntry {
                info_offset,
                address,
                length,
                address_size,
                offset: at as u64,
                size: 2 * n as u64,
            });
        }
    }
    out
}

/// A name-table (`.debug_pubnames`, `.debug_pubtypes`) set: the unit it
/// describes and the set's extent.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NameSet {
    pub info_offset: u64,
    pub offset: u64,
    pub size: u64,
}

pub fn name_sets(data: &[u8], endian: Endian) -> Vec<NameSet> {
    let mut out = Vec::new();
    let mut pos = 0usize;
    while pos < data.len() {
        let mut r = Reader::new(data, pos, endian);
        let Some((_, end, dwarf64)) = r.initial_length() else {
            break;
        };
        let (Some(_), Some(info_offset)) = (r.uint(2), r.offset(dwarf64)) else {
            break;
        };
        out.push(NameSet {
            info_offset,
            offset: pos as u64,
            size: (end - pos) as u64,
        });
        pos = end;
    }
    out
}

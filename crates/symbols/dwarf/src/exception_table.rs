//! A function's exception table (its LSDA, "language-specific data area", in
//! `.gcc_except_table`): the landing pads its calls unwind to, and what each
//! catches. The form GCC's and LLVM's C, C++, Objective-C, and Rust
//! personality routines read (LLVM's documentation, "Exception Handling
//! Tables", and the Itanium C++ ABI's).

use alloc::collections::BTreeSet;
use alloc::vec::Vec;

use turbonop_core::Endian;

use crate::Reader;

/// `DW_EH_PE_omit`: the field isn't there.
const OMIT: u8 = 0xFF;

/// How many bytes the table at the start of `data` takes, as it says itself:
/// its header, its calls, its actions, its types, and its exception
/// specifications. `None` if it isn't such a table, or is cut short.
///
/// ```
/// use turbonop_dwarf::exception_table::length;
/// // No base, no types; one call (unsigned LEB128s), to a cleanup.
/// let table = [0xFF, 0xFF, 0x01, 4, 0, 5, 9, 0, 0xCC, 0xCC];
/// assert_eq!(length(&table, turbonop_core::Endian::Little, 8), Some(8));
/// assert_eq!(length(&table[..5], turbonop_core::Endian::Little, 8), None);
/// ```
pub fn length(data: &[u8], endian: Endian, address_size: u8) -> Option<usize> {
    read(data, endian, address_size).map(|t| t.length)
}

/// The types (`std::type_info`s, in C++) that the table at the start of
/// `data`, which is at `address`, catches or allows: the address each entry
/// refers to, the type's or (if the table says so, `DW_EH_PE_indirect`) that
/// of a pointer to it. None of `catch (...)`, nor of what is relative to
/// anything but the entry. `None` if it isn't such a table, or is cut short.
///
/// ```
/// use turbonop_dwarf::exception_table::types;
/// // Types of 4 bytes, relative to where they are; a call that catches 1.
/// let table = [0xFF, 0x1B, 12, 1, 4, 0, 5, 9, 1, 1, 0, 0x20, 0, 0, 0];
/// let types = types(&table, 0x1000, turbonop_core::Endian::Little, 8);
/// assert_eq!(types, Some(vec![0x100B + 0x20]));
/// ```
pub fn types(data: &[u8], address: u64, endian: Endian, address_size: u8) -> Option<Vec<u64>> {
    let table = read(data, endian, address_size)?;
    let Some(size) = size(table.types, address_size) else {
        return Some(Vec::new());
    };
    let signed = table.types & 0x08 != 0;
    // (`DW_EH_PE_absptr` and `DW_EH_PE_pcrel`; and any `DW_EH_PE_indirect`.)
    let relative = match table.types & 0x70 {
        0 => false,
        0x10 => true,
        _ => return Some(Vec::new()),
    };
    let entry = |&index: &u64| {
        let back = index.checked_mul(size)?;
        let at = u64::try_from(table.types_end).ok()?.checked_sub(back)?;
        let mut r = Reader::new(data, usize::try_from(at).ok()?, endian);
        let value = r.uint(usize::try_from(size).ok()?)?;
        let value = match signed {
            true => crate::sext(value, u32::try_from(size).ok()?),
            false => value,
        };
        let base = if relative {
            address.checked_add(at)?
        } else {
            0
        };
        (value != 0).then(|| base.wrapping_add(value))
    };
    Some(table.used.iter().filter_map(entry).collect())
}

/// What a table says.
struct Table {
    length: usize,
    /// How its types are encoded, and where they end.
    types: u8,
    types_end: usize,
    /// Those its actions and specifications name, counted from 1, back from
    /// the end.
    used: BTreeSet<u64>,
}

/// Reads the table at the start of `data`.
fn read(data: &[u8], endian: Endian, address_size: u8) -> Option<Table> {
    let mut r = Reader::new(data, 0, endian);
    // Where landing pads are counted from, if not the function's start.
    let encoding = r.u8()?;
    if encoding != OMIT {
        skip(&mut r, encoding, address_size)?;
    }
    // Where the types end: they are counted back from there.
    let types = r.u8()?;
    let mut end = 0;
    if types != OMIT {
        let offset = usize::try_from(r.uleb()?).ok()?;
        end = r.pos.checked_add(offset)?;
    }
    let types_end = end;
    let encoding = r.u8()?;
    let calls = usize::try_from(r.uleb()?).ok()?;
    let actions = r.pos.checked_add(calls)?;
    end = end.max(actions);
    let mut read = Vec::new();
    while r.pos < actions {
        for _ in 0..3 {
            skip(&mut r, encoding, address_size)?;
        }
        if let Some(first) = r.uleb()?.checked_sub(1) {
            read.push(actions.checked_add(usize::try_from(first).ok()?)?);
        }
    }
    if r.pos != actions {
        return None;
    }
    // The chains of actions, each read once.
    read.sort_unstable();
    read.dedup();
    let mut seen = BTreeSet::new();
    let mut used = BTreeSet::new();
    while let Some(at) = read.pop() {
        if !seen.insert(at) {
            continue;
        }
        let mut r = Reader::new(data, at, endian);
        let filter = r.sleb()?;
        let next_from = r.pos;
        let next = r.sleb()?;
        end = end.max(r.pos);
        if next != 0 {
            let next = usize::try_from(i64::try_from(next_from).ok()?.checked_add(next)?).ok()?;
            read.push(next.checked_sub(actions).map(|_| next)?);
        }
        if let Ok(catches) = u64::try_from(filter)
            && catches > 0
            && types != OMIT
        {
            used.insert(catches);
        }
        // An exception specification: a list after the types.
        if filter < 0 && types != OMIT {
            let list = usize::try_from(filter.checked_neg()? - 1).ok()?;
            let mut r = Reader::new(data, types_end.checked_add(list)?, endian);
            loop {
                match r.uleb()? {
                    0 => break,
                    allows => used.insert(allows),
                };
            }
            end = end.max(r.pos);
        }
    }
    (end <= data.len()).then_some(Table {
        length: end,
        types,
        types_end,
        used,
    })
}

/// Passes a value of `encoding` (`DW_EH_PE_*`).
fn skip(r: &mut Reader<'_>, encoding: u8, address_size: u8) -> Option<()> {
    match encoding & 0x0F {
        1 => r.uleb().map(|_| ()),
        9 => r.sleb().map(|_| ()),
        _ => r.bytes(size(encoding, address_size)?).map(|_| ()),
    }
}

/// How many bytes a value of `encoding` takes, if that is one number.
fn size(encoding: u8, address_size: u8) -> Option<u64> {
    match encoding & 0x0F {
        _ if encoding == OMIT => None,
        0 => Some(u64::from(address_size)),
        2 | 0xA => Some(2),
        3 | 0xB => Some(4),
        4 | 0xC => Some(8),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn of(data: &[u8]) -> Option<usize> {
        length(data, Endian::Little, 8)
    }

    #[test]
    fn as_long_as_it_says() {
        // Types (4 bytes each, back from the end), and two actions.
        let catches = [
            0xFF, 0x9B, 18, 1, 4, // (The types end 18 from after the 18.)
            0, 5, 9, 1, // A call: its first action.
            1, 0, // Catch the first type.
            0, 0, // (To the types' alignment.)
            1, 2, 3, 4, 5, 6, 7, 8, // Two types.
        ];
        assert_eq!(of(&[&catches[..], &[0xAA; 9]].concat()), Some(21));
        // An action chain goes back, and an exception specification follows
        // the types.
        let specified = [
            0xFF, 0x9B, 13, 1, 4, 0, 5, 9, 3, // (The second action first.)
            0x7F, 0, // Specification 1 (filter -1).
            1, 0x7D, // Then the first (3 back from here).
            1, 2, 3, // (One type, and its alignment.)
            1, 0, // The specification: type 1.
        ];
        assert_eq!(of(&specified), Some(18));
        assert_eq!(of(&specified[..17]), None);
        // Calls of 4 bytes each, and a base.
        let fixed = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0xFF, 3, 13];
        let fixed = [&fixed[..], &[0; 13]].concat();
        assert_eq!(of(&fixed), Some(25));
    }

    /// Those named by an action or a specification; relative, and not.
    #[test]
    fn types_caught() {
        let of = |data: &[u8]| types(data, 0x1000, Endian::Little, 8);
        let relative = [
            0xFF, 0x9B, 18, 1, 4, 0, 5, 9, 1, // Indirect, relative: a call.
            2, 1, 1, 0, // Catch the second, then the first.
            0x10, 0, 0, 0, 0xF0, 0xFF, 0xFF, 0xFF, // 0x100D + 16, 0x1011 - 16.
        ];
        assert_eq!(of(&relative), Some(alloc::vec![0x1001, 0x101D]));
        // `catch (...)` has no type.
        let mut any = relative;
        any[17..].fill(0);
        assert_eq!(of(&any), Some(alloc::vec![0x101D]));
        // A type before the table is none of its.
        let mut before = relative;
        before[9] = 60;
        assert_eq!(of(&before), Some(alloc::vec![0x1001]));
        // Absolute, of 4 bytes; and with no types at all.
        let absolute = [0xFF, 3, 12, 1, 4, 0, 5, 9, 1, 1, 0, 0x78, 0x56, 0x34, 0x12];
        assert_eq!(of(&absolute), Some(alloc::vec![0x1234_5678]));
        assert_eq!(of(&[0xFF, 0xFF, 1, 4, 0, 5, 9, 0]), Some(Vec::new()));
    }

    #[test]
    fn what_is_no_table() {
        assert_eq!(of(&[]), None);
        assert_eq!(of(&[0xFF, 0xFF, 0x0E, 4, 0, 0, 0, 0]), None);
        // (Its calls end within one; an action before the actions.)
        assert_eq!(of(&[0xFF, 0xFF, 1, 3, 0, 5, 9, 0]), None);
        assert_eq!(of(&[0xFF, 0xFF, 1, 4, 0, 5, 9, 1, 1, 0x70]), None);
        // Actions that go around are read once.
        assert_eq!(of(&[0xFF, 0xFF, 1, 4, 0, 5, 9, 1, 1, 0x7F]), Some(10));
        // Nothing overflows.
        for at in 0..12 {
            let mut data = [0xFF; 32];
            data[at] = 1;
            let _ = of(&data);
        }
    }
}

//! The string table: reading names from it, and building one.
//!
//! The table starts with its size (its own 4 bytes included), and offsets
//! count from that size field. A long section name refers to it as
//! `/<decimal offset>`, or, for offsets above 9,999,999, LLVM's
//! `//<6 base-64 digits>`. A long symbol name is four zero bytes and the
//! offset.

use alloc::vec::Vec;
use core::cmp::Ordering;

use turbonop_coff::raw::name_field_text;

use crate::object::Style;

/// The size of the table's size field, which leads it: offsets count
/// from it, so the first string is at this offset.
pub(crate) const SIZE_FIELD: usize = size_of::<u32>();

/// The largest offset a section's name field gives in decimal
/// (`/<seven digits>`).
const MAX_DECIMAL_OFFSET: u32 = 9_999_999;

/// The base-64 digits of LLVM's `//<base 64>` section names, by value.
const BASE64_DIGITS: &[u8; 64] =
    b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

/// The NUL-terminated string at `offset` in `table` (up to the end of the
/// table, if it has no NUL). Offset 0, which a symbol's all-zero name
/// field holds, is the empty name.
pub(crate) fn get(table: &[u8], offset: u32) -> Option<&[u8]> {
    let start = usize::try_from(offset).ok()?;
    if start == 0 {
        return Some(&[]);
    }
    if start < SIZE_FIELD {
        return None;
    }
    let rest = table.get(start..)?;
    if rest.is_empty() {
        return None;
    }
    let len = memchr::memchr(0, rest).unwrap_or(rest.len());
    Some(&rest[..len])
}

/// The string-table offset a section's name field refers to, if it is of
/// the form `/<decimal>` or `//<base 64>`.
pub(crate) fn section_name_offset(field: &[u8; 8]) -> Option<u32> {
    turbonop_coff::section_name_offset(name_field_text(field))
}

/// The name field of a section whose name is at `offset` in the string
/// table: `/<decimal>` (NUL-padded) up to 9,999,999, and LLVM's
/// `//<base 64>` above.
pub(crate) fn section_name_field(offset: u32) -> [u8; 8] {
    let mut field = [0u8; 8];
    if offset <= MAX_DECIMAL_OFFSET {
        let mut digits = [0u8; 7];
        let mut rest = offset;
        let mut len = 0;
        loop {
            digits[len] = b'0' + (rest % 10) as u8;
            len += 1;
            rest /= 10;
            if rest == 0 {
                break;
            }
        }
        field[0] = b'/';
        for position in 0..len {
            field[1 + position] = digits[len - 1 - position];
        }
    } else {
        field[0] = b'/';
        field[1] = b'/';
        let mut rest = offset;
        for position in (2..8).rev() {
            field[position] = BASE64_DIGITS[(rest % 64) as usize];
            rest /= 64;
        }
    }
    field
}

/// A name the table must hold, and where it was in the table read, if
/// anywhere.
pub(crate) struct Request<'a> {
    /// The name.
    pub name: &'a [u8],
    /// Its offset in the table read, if it had one there.
    pub hint: Option<u32>,
}

/// Builds the string table for `requests` (symbol names in order, then
/// section names), and gives each request's offset.
///
/// With `recorded` (the table as read), the table is that table, with any
/// names it lacks appended (its size field is rewritten only then); a
/// request whose hint still names its string there keeps it. Otherwise the
/// table is built afresh in `style`.
pub(crate) fn build(
    requests: &[Request<'_>],
    recorded: Option<&[u8]>,
    style: Style,
) -> (Vec<u8>, Vec<u32>) {
    match recorded {
        Some(table) => extend(requests, table),
        None => match style {
            Style::Msvc => per_use(requests),
            Style::Llvm => tail_merged(requests),
        },
    }
}

/// The table as read, with the names it lacks appended.
fn extend(requests: &[Request<'_>], table: &[u8]) -> (Vec<u8>, Vec<u32>) {
    let mut offsets = alloc::vec![0u32; requests.len()];
    let mut missing = Vec::new();
    for (request_index, request) in requests.iter().enumerate() {
        match request.hint {
            Some(at) if get(table, at) == Some(request.name) && at != 0 => {
                offsets[request_index] = at;
            }
            _ => missing.push(request_index),
        }
    }
    let mut out = table.to_vec();
    if missing.is_empty() {
        return (out, offsets);
    }
    // The table's strings, by content, to reuse an entry that has the name.
    let mut existing: Vec<(&[u8], u32)> = Vec::new();
    let mut start = SIZE_FIELD;
    while start < table.len() {
        let len = table[start..]
            .iter()
            .position(|&b| b == 0)
            .unwrap_or(table.len() - start);
        // Offsets past 4 GiB can't be referred to; the writer refuses such
        // tables.
        existing.push((
            &table[start..start + len],
            u32::try_from(start).unwrap_or(u32::MAX),
        ));
        start += len + 1;
    }
    existing.sort_unstable();
    // Names appended are themselves deduplicated, in first-use order.
    let names: Vec<&[u8]> = missing
        .iter()
        .map(|&request_index| requests[request_index].name)
        .collect();
    let leads = leads(&names);
    if out.len() < SIZE_FIELD {
        out.resize(SIZE_FIELD, 0);
    }
    if out.len() > SIZE_FIELD && out.last().is_some_and(|&b| b != 0) {
        out.push(0);
    }
    for (missing_index, &request_index) in missing.iter().enumerate() {
        let name = names[missing_index];
        let lead = leads[missing_index] as usize;
        offsets[request_index] = if lead == missing_index {
            let at = existing
                .binary_search_by(|e| e.0.cmp(name).then(Ordering::Greater))
                .unwrap_err();
            match existing.get(at).filter(|e| e.0 == name) {
                Some(&(_, at)) => at,
                None => {
                    let at = u32::try_from(out.len()).unwrap_or(u32::MAX);
                    out.extend_from_slice(name);
                    out.push(0);
                    at
                }
            }
        } else {
            offsets[missing[lead]]
        };
    }
    let size = u32::try_from(out.len()).unwrap_or(u32::MAX);
    out[..SIZE_FIELD].copy_from_slice(&size.to_le_bytes());
    (out, offsets)
}

/// For each of `names`, the position of the first name equal to it.
fn leads(names: &[&[u8]]) -> Vec<u32> {
    let mut order: Vec<u32> = (0..names.len() as u32).collect();
    order.sort_unstable_by(|&a, &b| names[a as usize].cmp(names[b as usize]).then(a.cmp(&b)));
    let mut leads = alloc::vec![0u32; names.len()];
    let mut run_start = 0;
    while run_start < order.len() {
        let lead = order[run_start];
        let mut run_end = run_start;
        while run_end < order.len() && names[order[run_end] as usize] == names[lead as usize] {
            leads[order[run_end] as usize] = lead;
            run_end += 1;
        }
        run_start = run_end;
    }
    leads
}

/// MSVC's table: an entry for each use, in order, the same name as often
/// as it is used.
fn per_use(requests: &[Request<'_>]) -> (Vec<u8>, Vec<u32>) {
    let mut out = alloc::vec![0u8; SIZE_FIELD];
    let mut offsets = Vec::with_capacity(requests.len());
    for request in requests {
        offsets.push(u32::try_from(out.len()).unwrap_or(u32::MAX));
        out.extend_from_slice(request.name);
        out.push(0);
    }
    let size = u32::try_from(out.len()).unwrap_or(u32::MAX);
    out[..SIZE_FIELD].copy_from_slice(&size.to_le_bytes());
    (out, offsets)
}

/// LLVM's table (`StringTableBuilder::finalize` for COFF): each distinct
/// name once, sorted so that a name that ends the one before it is stored
/// as a pointer into it (turbonop-core's [`string_table`] of the COFF
/// kind).
///
/// [`string_table`]: turbonop_core::string_table
fn tail_merged(requests: &[Request<'_>]) -> (Vec<u8>, Vec<u32>) {
    let names: Vec<&[u8]> = requests.iter().map(|r| r.name).collect();
    let table = turbonop_core::string_table::build(turbonop_core::string_table::Kind::Coff, &names);
    (table.bytes, table.offsets)
}

#[cfg(test)]
#[path = "strings_tests.rs"]
mod tests;

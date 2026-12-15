//! The GNU (and System V) dialect, and thin archives (F1 to F27, F54 to
//! F56).
//!
//! `!<arch>\n` (`!<thin>\n`), then:
//!
//! 1. The index, `/` (F20): a big-endian 32-bit count, each symbol's
//!    member's header offset, the NUL-terminated names, and a NUL to an
//!    even size. Past 4 GiB, `/SYM64/` (F23): the same with 64-bit count
//!    and offsets, padded with NULs to 8 bytes (GNU `ar`) or 2
//!    (`llvm-ar`).
//! 2. The long names, `//` (F16): `name/\n` for each name of 16 bytes or
//!    more (F15; `llvm-ar`: or holding a `/`), in member order (GNU `ar`:
//!    every time; `llvm-ar`: once, F18), then a `\n` to an even size, inside
//!    the size; its header's fields blank (F12).
//! 3. The members: `name/` or `/<offset into //>`, the fields, the size,
//!    then the data and a `\n` after an odd size (F2, F3).
//!
//! A thin archive (F54) names every member through `//` (GNU `ar` once for
//! a name the member before has too, F54a; `llvm-ar` each time; by
//! both tools), and holds no data: each header says its file's size, and
//! headers follow one another. A member of a regular archive that GNU `ar`
//! put in a thin one is named `/<offset>:<header offset>` (F56).

use alloc::collections::BTreeMap;
use alloc::vec::Vec;

use crate::unix::{
    Archiver, Entry, FOUR_GIB, HEADER_LEN, Layout, Options, Placed, WriteError, align_up, decimal,
    finish, header, index_names, relative_offsets, table_fields,
};
use crate::{Fields, IndexSymbol, table_name};

/// Whether a name is stored in the header itself (`name/`) rather than in
/// `//` (F15, F54, F60).
pub fn is_short(name: &[u8], thin: bool, archiver: Archiver) -> bool {
    !thin
        && name.len() <= crate::header::MAX_SHORT_NAME
        && (archiver == Archiver::GnuAr || !name.contains(&b'/'))
}

pub(super) fn layout(
    entries: &[Entry<'_>],
    symbols: Option<&[IndexSymbol<'_>]>,
    options: &Options,
) -> Result<Layout, WriteError> {
    let archiver = options.archiver;
    let thin = options.thin;
    let mut long: Vec<u8> = Vec::new();
    // (`llvm-ar` writes each long name once.)
    let mut seen: BTreeMap<&[u8], u64> = BTreeMap::new();
    let mut members = Vec::with_capacity(entries.len());
    // The member before's long name, and its offset.
    let mut previous: Option<(&[u8], u64)> = None;
    for (i, e) in entries.iter().enumerate() {
        // (An empty name would be `/`, the index's.)
        if e.name.is_empty() {
            return Err(WriteError::BadName { member: i });
        }
        let mut field = Vec::with_capacity(crate::header::len(crate::header::NAME));
        if is_short(e.name, thin, archiver) {
            previous = None;
            field.extend_from_slice(e.name);
            field.push(b'/');
        } else {
            if e.name.contains(&b'\n') || e.name.contains(&0) {
                return Err(WriteError::BadName { member: i });
            }
            // (GNU `ar`, thin: a name the member before has too is in `//`
            // once, F54a.)
            let repeated = previous
                .filter(|(n, _)| thin && archiver == Archiver::GnuAr && *n == e.name)
                .map(|(_, at)| at);
            let at = match (repeated, seen.get(e.name)) {
                (Some(at), _) => at,
                (None, Some(&at)) if !thin && archiver == Archiver::LlvmAr => at,
                _ => {
                    let at = long.len() as u64;
                    long.extend_from_slice(e.name);
                    long.extend_from_slice(b"/\n");
                    if !thin && archiver == Archiver::LlvmAr {
                        seen.insert(e.name, at);
                    }
                    at
                }
            };
            previous = Some((e.name, at));
            field.push(b'/');
            decimal(&mut field, at);
            if let Some(o) = e.origin.filter(|_| thin) {
                field.push(b':');
                decimal(&mut field, o);
            }
        }
        if field.len() > crate::header::len(crate::header::NAME) {
            return Err(WriteError::BadName { member: i });
        }
        let mut h = Vec::with_capacity(HEADER_LEN);
        header(&mut h, &field, &e.fields, e.size);
        let data = if thin { 0 } else { e.size };
        members.push(Placed {
            header: h,
            data,
            padding: u8::from(data & 1 == 1),
            offset: 0,
        });
    }
    if long.len() % 2 == 1 {
        long.push(b'\n');
    }
    let long_size = if long.is_empty() {
        0
    } else {
        (HEADER_LEN + long.len()) as u64
    };
    let (relative, last) = relative_offsets(&members);
    let magic: &[u8] = if thin {
        crate::THIN_MAGIC
    } else {
        crate::MAGIC
    };
    let mut head = Vec::new();
    head.extend_from_slice(magic);
    if options.index
        && let Some(symbols) = symbols
    {
        let (names, _) = index_names(symbols, archiver);
        let count = symbols.len() as u64;
        let table32 = align_up(4 + 4 * count + names.len() as u64, 2);
        let headers32 = magic.len() as u64 + HEADER_LEN as u64 + table32 + long_size;
        let wide = match archiver {
            // An indexed member's header at or past 4 GiB (F24).
            Archiver::GnuAr => symbols
                .iter()
                .any(|s| headers32 + relative[s.member as usize] >= FOUR_GIB),
            // The last member's (F24).
            Archiver::LlvmAr => headers32 + last >= options.sym64_threshold.unwrap_or(FOUR_GIB),
        };
        let word: u64 = if wide { 8 } else { 4 };
        let unpadded = word + word * count + names.len() as u64;
        let table = if wide && archiver == Archiver::GnuAr {
            align_up(unpadded, 8)
        } else {
            align_up(unpadded, 2)
        };
        let base = magic.len() as u64 + HEADER_LEN as u64 + table + long_size;
        let name = if wide {
            table_name::SYMBOL_TABLE_64
        } else {
            table_name::SYMBOL_TABLE
        };
        header(&mut head, name, &table_fields(options.index_date()), table);
        let put = |head: &mut Vec<u8>, v: u64| {
            if wide {
                head.extend_from_slice(&v.to_be_bytes());
            } else {
                head.extend_from_slice(&u32::try_from(v).unwrap_or(u32::MAX).to_be_bytes());
            }
        };
        put(&mut head, count);
        for s in symbols {
            put(&mut head, base + relative[s.member as usize]);
        }
        head.extend_from_slice(&names);
        head.resize(
            head.len() + usize::try_from(table - unpadded).unwrap_or(0),
            0,
        );
    }
    if !long.is_empty() {
        header(
            &mut head,
            table_name::LONG_NAMES,
            &Fields::BLANK,
            long.len() as u64,
        );
        head.extend_from_slice(&long);
    }
    Ok(finish(head, members))
}

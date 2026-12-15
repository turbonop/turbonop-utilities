//! The BSD dialect (`llvm-ar --format=bsd`, F43 to F47), which Darwin's
//! ([`crate::darwin`]) extends.
//!
//! `!<arch>\n`, then the index and the members, each named `#1/<L>`: the
//! name follows the header, padded with NULs to `L` bytes so that what
//! follows starts 8-aligned, and the size counts it (F43). (`llvm-ar` pads
//! from the start of the first member, not of the file: the same offsets
//! but in the hybrid of F25.)
//!
//! The index, `__.SYMDEF` (F44), is little-endian: the byte size of the
//! entries (8 per symbol), each entry (the name's offset in the strings,
//! the member's header offset), the strings' size, the NUL-terminated
//! names, NULs to a multiple of 8. Its header is dated 0 (or now), owner,
//! group, and mode 0. A member's data is followed by a `\n` when its size
//! is odd, outside the size.
//!
//! An index whose last member's header would be past 4 GiB is written as
//! GNU's `/SYM64/`, with the members still BSD's (F25).

use alloc::vec::Vec;

use crate::darwin;
use crate::unix::{
    Archiver, Dialect, Entry, FOUR_GIB, HEADER_LEN, Layout, Options, Placed, WriteError, align_up,
    decimal, finish, header, index_names, relative_offsets, table_fields,
};
use crate::{Fields, IndexSymbol, table_name};

/// What a BSD name's NULs (and Darwin's padding of members' data) align
/// to.
pub const ALIGNMENT: u64 = 8;

/// The NULs after a BSD name, so that what follows a header at `at` (from
/// the start of the members) and its name is 8-aligned.
pub fn name_padding(at: u64, name_len: usize) -> u64 {
    (ALIGNMENT - (at + HEADER_LEN as u64 + name_len as u64) % ALIGNMENT) % ALIGNMENT
}

/// Appends a BSD header at `at`: `#1/<L>`, the fields, the size (`L` and
/// `size`), the name, and its NULs.
fn bsd_header(out: &mut Vec<u8>, at: u64, name: &[u8], fields: &Fields, size: u64) {
    let pad = name_padding(at, name.len());
    let len = name.len() as u64 + pad;
    let mut field = Vec::with_capacity(crate::header::len(crate::header::NAME));
    field.extend_from_slice(b"#1/");
    decimal(&mut field, len);
    header(out, &field, fields, len + size);
    out.extend_from_slice(name);
    out.resize(out.len() + usize::try_from(pad).unwrap_or(0), 0);
}

pub(super) fn layout(
    entries: &[Entry<'_>],
    symbols: Option<&[IndexSymbol<'_>]>,
    options: &Options,
) -> Result<Layout, WriteError> {
    let is_darwin = options.dialect == Dialect::Darwin;
    let dates = (is_darwin && options.deterministic).then(|| darwin::unique_dates(entries));
    let mut members = Vec::with_capacity(entries.len());
    let mut at = 0u64;
    for (i, e) in entries.iter().enumerate() {
        // (Readers end a name at its first NUL, the padding's, and take a
        // member whose name starts `__.SYMDEF` for the index.)
        if e.name.contains(&0) || e.name.starts_with(table_name::BSD_SYMBOL_TABLE) {
            return Err(WriteError::BadName { member: i });
        }
        let fields = match &dates {
            Some(d) => darwin::dated(&e.fields, d[i]),
            None => e.fields,
        };
        let member_padding = if is_darwin {
            darwin::member_padding(e.size)
        } else {
            0
        };
        // (The size field counts the name and its NULs too.)
        let stored_name = e.name.len() as u64 + name_padding(at, e.name.len());
        if stored_name.saturating_add(e.size + member_padding) > crate::header::MAX_SIZE {
            return Err(WriteError::MemberTooLarge { member: i });
        }
        let mut h = Vec::with_capacity(HEADER_LEN + e.name.len() + 8);
        bsd_header(&mut h, at, e.name, &fields, e.size + member_padding);
        let tail = (e.size + member_padding) & 1;
        let padding = u8::try_from(member_padding + tail).unwrap_or(0);
        at += h.len() as u64 + e.size + u64::from(padding);
        members.push(Placed {
            header: h,
            data: e.size,
            padding,
            offset: 0,
        });
    }
    let (relative, last) = relative_offsets(&members);
    let mut head = Vec::new();
    head.extend_from_slice(crate::MAGIC);
    // Darwin's index is there with no objects too (F44), and then has no
    // names, not even `llvm-ar`'s three NULs.
    let (table, objects) = match symbols {
        Some(s) => (Some(s), true),
        None if is_darwin => (Some(&[][..]), false),
        None => (None, false),
    };
    if options.index
        && let Some(symbols) = table
    {
        let (names, name_offsets) = if objects {
            index_names(symbols, Archiver::LlvmAr)
        } else {
            (Vec::new(), Vec::new())
        };
        let count = symbols.len() as u64;
        let magic = crate::MAGIC.len() as u64;
        let table32 = align_up(4 + 8 * count + 4 + names.len() as u64, ALIGNMENT);
        // `__.SYMDEF` at 8: `#1/12`.
        let symdef = table_name::BSD_SYMBOL_TABLE;
        let symdef_name = symdef.len() as u64 + name_padding(magic, symdef.len());
        let headers32 = magic + HEADER_LEN as u64 + symdef_name + table32;
        let wide = headers32 + last >= options.sym64_threshold.unwrap_or(FOUR_GIB);
        let date = table_fields(options.index_date());
        if wide && !is_darwin {
            // GNU's `/SYM64/` (F25), as `llvm-ar` pads it.
            let unpadded = 8 + 8 * count + names.len() as u64;
            let table = align_up(unpadded, 2);
            let base = magic + HEADER_LEN as u64 + table;
            header(&mut head, table_name::SYMBOL_TABLE_64, &date, table);
            head.extend_from_slice(&count.to_be_bytes());
            for s in symbols {
                head.extend_from_slice(&(base + relative[s.member as usize]).to_be_bytes());
            }
            head.extend_from_slice(&names);
            head.resize(
                head.len() + usize::try_from(table - unpadded).unwrap_or(0),
                0,
            );
        } else {
            let word: u64 = if wide { 8 } else { 4 };
            let name = if wide {
                table_name::BSD_SYMBOL_TABLE_64
            } else {
                table_name::BSD_SYMBOL_TABLE
            };
            let unpadded = word + 2 * word * count + word + names.len() as u64;
            let table = align_up(unpadded, ALIGNMENT);
            let name_len = name.len() as u64 + name_padding(magic, name.len());
            let base = magic + HEADER_LEN as u64 + name_len + table;
            bsd_header(&mut head, magic, name, &date, table);
            let put = |head: &mut Vec<u8>, v: u64| {
                if wide {
                    head.extend_from_slice(&v.to_le_bytes());
                } else {
                    head.extend_from_slice(&u32::try_from(v).unwrap_or(u32::MAX).to_le_bytes());
                }
            };
            put(&mut head, 2 * word * count);
            for (symbol, &name_offset) in symbols.iter().zip(&name_offsets) {
                put(&mut head, name_offset);
                put(&mut head, base + relative[symbol.member as usize]);
            }
            put(&mut head, names.len() as u64);
            head.extend_from_slice(&names);
            head.resize(
                head.len() + usize::try_from(table - unpadded).unwrap_or(0),
                0,
            );
        }
    }
    Ok(finish(head, members))
}

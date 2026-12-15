//! `llvm-ar`'s COFF dialect (F50 to F53): the default for COFF members, and
//! `--format=coff`. Microsoft's layout, as `llvm-lib` writes it
//! ([`crate::coff`]): the first linker member `/` (GNU's index, each name
//! once, the first member to define it winning), the second linker member
//! (little-endian, the names sorted, members numbered from 1), `//` (each
//! name NUL-terminated), then the members.
//!
//! With `S`, or more than 0xFFFE members, `llvm-ar` writes the GNU dialect
//! instead; and when the last member's header would be past 4 GiB (or
//! `SYM64_THRESHOLD`), GNU's with `/SYM64/`.

use alloc::vec::Vec;

use crate::coff::{self as microsoft, Conventions, MemberHeader, MemberSymbol, MemberSymbols};
use crate::unix::{
    Archiver, Dialect, Entry, FOUR_GIB, Layout, Options, Placed, WriteError, by_member,
    table_fields,
};
use crate::{Fields, IndexSymbol, gnu};

/// The most members the second linker member numbers (16-bit, F53).
pub const MAX_MEMBERS: usize = 0xFFFE;

pub(crate) fn layout(
    entries: &[Entry<'_>],
    symbols: Option<&[IndexSymbol<'_>]>,
    options: &Options,
) -> Result<Layout, WriteError> {
    let as_gnu = |threshold: Option<u64>| {
        let o = Options {
            dialect: Dialect::Gnu,
            sym64_threshold: threshold.or(options.sym64_threshold),
            ..*options
        };
        gnu::layout(entries, symbols, &o)
    };
    if !options.index || entries.len() > MAX_MEMBERS {
        return as_gnu(None);
    }
    let headers: Vec<MemberHeader<'_>> = entries
        .iter()
        .map(|e| MemberHeader {
            name: e.name,
            fields: e.fields,
            size: e.size,
        })
        .collect();
    let all = symbols.unwrap_or(&[]);
    let index = microsoft::Index::build(
        by_member(all, entries.len())
            .into_iter()
            .enumerate()
            .map(|(i, s)| {
                (
                    u32::try_from(i).unwrap_or(u32::MAX),
                    MemberSymbols {
                        symbols: s
                            .iter()
                            .map(|s| MemberSymbol::defined(s.name.clone()))
                            .collect(),
                        ec_symbols: Vec::new(),
                    },
                )
            }),
        microsoft::Tool::LlvmLib,
        false,
    );
    let conventions = Conventions {
        table_fields: table_fields(options.index_date()),
        long_names_fields: Fields::BLANK,
        tables_padded_inside: true,
        padding: b'\n',
    };
    let threshold = options.sym64_threshold.unwrap_or(FOUR_GIB);
    let microsoft_layout = match microsoft::Layout::new(
        &headers,
        &index,
        conventions,
        microsoft::SizeLimit::Offsets,
    ) {
        Ok(microsoft_layout) => microsoft_layout,
        // (Past 32 bits: GNU's `/SYM64/`.)
        Err(microsoft::WriteError::OffsetTooLarge { .. }) => return as_gnu(Some(0)),
        Err(microsoft::WriteError::MemberTooLarge { member }) => {
            return Err(WriteError::MemberTooLarge { member });
        }
        Err(microsoft::WriteError::BadName { member }) => {
            return Err(WriteError::BadName { member });
        }
        Err(e) => return Err(WriteError::Coff(e)),
    };
    let head = microsoft_layout.head().len() as u64;
    let last = entries
        .len()
        .checked_sub(1)
        .map_or(0, |i| microsoft_layout.offset(i) - head);
    if head + last >= threshold {
        return as_gnu(Some(0));
    }
    let members = (0..entries.len())
        .map(|i| {
            let header = microsoft_layout.header(i).to_vec();
            let data = entries[i].size;
            let padding = microsoft_layout.span(i) - header.len() as u64 - data;
            Placed {
                header,
                data,
                padding: u8::try_from(padding).unwrap_or(0),
                offset: microsoft_layout.offset(i),
            }
        })
        .collect();
    debug_assert_eq!(options.archiver, Archiver::LlvmAr);
    Ok(Layout {
        head: microsoft_layout.head().to_vec(),
        members,
        size: microsoft_layout.size(),
    })
}

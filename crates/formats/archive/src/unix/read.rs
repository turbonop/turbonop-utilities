//! Taking an archive apart into what [`super::write`] takes: its members
//! (names, header fields, data), its dialect, and its index's symbols.

use alloc::borrow::Cow;
use alloc::vec::Vec;
use core::fmt;

use super::{Archiver, Dialect, Entry, NewMember, Options};
use crate::{Archive, HEADER_SIZE, Member, MemberKind};
use crate::{Fields, IndexSymbol, table_name};

/// An archive's contents, as [`super::write`] takes them.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Contents<'a> {
    /// The members, in order (the tables left out).
    pub members: Vec<NewMember<'a>>,
    /// The dialect, whether thin, whether indexed, and the index's date
    /// (the archiver is [`Archiver::GnuAr`]: [`Contents::write`] says
    /// whose conventions to write).
    pub options: Options,
    /// The index's symbols, each with its member's position; `None` with
    /// no index, or a Darwin index of no objects (no names at all).
    pub symbols: Option<Vec<IndexSymbol<'a>>>,
}

/// Why an archive can't be taken apart.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReadError {
    /// A member's header is damaged, or the file ends inside a member.
    Truncated {
        /// Where.
        offset: u64,
    },
    /// Bytes follow the last member.
    TrailingBytes {
        /// Where they start.
        offset: u64,
    },
    /// The index names a header offset that is no member's.
    BadIndex,
    /// A header field holds what a header can't be written with.
    BadFields {
        /// The member's header offset.
        offset: u64,
    },
}

impl fmt::Display for ReadError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ReadError::Truncated { offset } => {
                write!(f, "truncated or malformed archive at {offset:#x}")
            }
            ReadError::TrailingBytes { offset } => {
                write!(f, "bytes after the last member, at {offset:#x}")
            }
            ReadError::BadIndex => f.write_str("the index names no member"),
            ReadError::BadFields { offset } => {
                write!(f, "the header at {offset:#x} has fields too long")
            }
        }
    }
}

impl core::error::Error for ReadError {}

/// A little-endian number of up to 8 bytes.
fn le(bytes: &[u8]) -> u64 {
    bytes
        .iter()
        .rev()
        .fold(0, |value, &byte| (value << 8) | u64::from(byte))
}

/// A BSD index's strings' size (its `strsize`).
fn bsd_strings_size(data: &[u8], wide: bool) -> Option<u64> {
    let width = if wide { 8 } else { 4 };
    let ranlib = usize::try_from(le(data.get(..width)?)).ok()?;
    let at = width.checked_add(ranlib)?;
    Some(le(data.get(at..at.checked_add(width)?)?))
}

fn borrowed<'a>(name: &Cow<'a, [u8]>, offset: u64) -> Result<&'a [u8], ReadError> {
    match name {
        Cow::Borrowed(b) => Ok(b),
        Cow::Owned(_) => Err(ReadError::BadFields { offset }),
    }
}

impl<'a> Contents<'a> {
    /// Takes `archive` apart.
    pub fn read(archive: &Archive<'a>) -> Result<Self, ReadError> {
        let data = archive.data();
        let all: Vec<Member<'a>> = archive.members().collect();
        // Every member whole, and nothing after the last.
        let mut end = crate::MAGIC.len() as u64;
        for m in &all {
            if m.header_offset != end {
                return Err(ReadError::Truncated { offset: end });
            }
            let in_file = archive.is_thin() && m.kind == MemberKind::File;
            if !in_file
                && (m.data_offset - m.header_offset - HEADER_SIZE) + m.data.len() as u64 != m.size
            {
                return Err(ReadError::Truncated {
                    offset: m.header_offset,
                });
            }
            end = if in_file {
                m.header_offset + HEADER_SIZE
            } else {
                m.end()
            };
        }
        if end < data.len() as u64 {
            return Err(ReadError::TrailingBytes { offset: end });
        }
        let tables: Vec<&Member<'a>> = all
            .iter()
            .take_while(|m| m.kind != MemberKind::File)
            .collect();
        let files: Vec<&Member<'a>> = all.iter().filter(|m| m.kind == MemberKind::File).collect();
        let bsd_names = all
            .iter()
            .any(|m| m.data_offset > m.header_offset + HEADER_SIZE);
        let linker_members = tables
            .iter()
            .filter(|m| &*m.name == table_name::SYMBOL_TABLE)
            .count();
        let dialect = if archive.is_thin() {
            Dialect::Gnu
        } else if linker_members >= 2 {
            Dialect::Coff
        } else if bsd_names {
            if files
                .iter()
                .all(|m| (m.data.len() as u64).is_multiple_of(crate::bsd::ALIGNMENT))
            {
                Dialect::Darwin
            } else {
                Dialect::Bsd
            }
        } else {
            Dialect::Gnu
        };
        let table = tables.iter().find(|m| m.kind == MemberKind::SymbolTable);
        let mut options = Options::new(Archiver::GnuAr, dialect);
        options.thin = archive.is_thin();
        options.index = table.is_some();
        if let Some(t) = table {
            let date = core::str::from_utf8(t.date)
                .ok()
                .and_then(|d| d.parse::<i64>().ok())
                .unwrap_or(0);
            options.deterministic = date == 0;
            options.now = date;
        }
        let symbols = match table {
            None => None,
            Some(t) => {
                let list = if dialect == Dialect::Coff {
                    archive.first_linker_member().unwrap_or_default()
                } else {
                    archive.symbols()
                };
                let bsd = t.name.starts_with(table_name::BSD_SYMBOL_TABLE);
                let no_objects = bsd
                    && list.is_empty()
                    && bsd_strings_size(t.data, t.name.ends_with(b"_64")) == Some(0);
                if no_objects {
                    None
                } else {
                    let mut out = Vec::with_capacity(list.len());
                    for s in list {
                        let member = files
                            .binary_search_by_key(&s.member, |m| m.header_offset)
                            .map_err(|_| ReadError::BadIndex)?;
                        out.push(IndexSymbol {
                            name: Cow::Borrowed(s.name),
                            member: u32::try_from(member).map_err(|_| ReadError::BadIndex)?,
                        });
                    }
                    Some(out)
                }
            }
        };
        let mut members = Vec::with_capacity(files.len());
        for m in files {
            let fields = Fields::of(m).ok_or(ReadError::BadFields {
                offset: m.header_offset,
            })?;
            members.push(NewMember {
                entry: Entry {
                    name: borrowed(&m.name, m.header_offset)?,
                    origin: m.origin,
                    fields,
                    size: m.size - (m.data_offset - m.header_offset - HEADER_SIZE),
                },
                data: m.data,
            });
        }
        // A Darwin archive in deterministic mode dates each name's copies
        // 1, 2, ..., the others 0: without an index, whether its members'
        // dates are so is what tells the mode; with one dated 0
        // (deterministic), members dated otherwise are BSD's, whose data
        // happens to be padded as Darwin's is.
        if dialect == Dialect::Darwin {
            let entries: Vec<Entry<'a>> = members.iter().map(|m| m.entry).collect();
            let unique = crate::darwin::unique_dates(&entries)
                .iter()
                .zip(&members)
                .all(|(&d, m)| {
                    core::str::from_utf8(m.entry.fields.date())
                        .ok()
                        .and_then(|t| t.parse::<u64>().ok())
                        == Some(d)
                });
            if table.is_none() {
                options.deterministic = unique;
            } else if options.deterministic && !unique {
                options.dialect = Dialect::Bsd;
            }
        }
        Ok(Self {
            members,
            options,
            symbols,
        })
    }

    /// The archive written again with `archiver`'s conventions.
    pub fn write(&self, archiver: Archiver) -> Result<Vec<u8>, super::WriteError> {
        let options = Options {
            archiver,
            ..self.options
        };
        super::write(&self.members, self.symbols.as_deref(), &options)
    }
}

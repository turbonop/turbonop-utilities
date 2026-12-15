//! `ar` archives: static libraries (`.lib` for COFF, `.a` for ELF and
//! Mach-O) and Microsoft import libraries.
//!
//! An archive is `!<arch>\n` followed by members, each a 60-byte header and
//! its data (padded to an even length). Three dialects name members and
//! index symbols differently:
//!
//! - **GNU** (and System V): names end with `/`; `//` holds long names,
//!   referred to as `/<offset>`; `/` (or `/SYM64/`) is a symbol table of
//!   big-endian member offsets.
//! - **Microsoft**: like GNU, but there are two symbol tables named `/`
//!   (the second, little-endian and sorted, indexes members by number), and
//!   an optional `/<ECSYMBOLS>/` for ARM64EC. The import libraries of some
//!   Windows SDKs (10.0.22000 and 10.0.22621) have an `/<XFGHASHMAP>/` too.
//! - **BSD** (and Darwin): names of the form `#1/<length>` are stored at
//!   the start of the member's data; `__.SYMDEF` (or `__.SYMDEF SORTED`,
//!   `__.SYMDEF_64`) is the symbol table.
//!
//! *Thin* archives (`!<thin>\n`) name their members' files instead of
//! holding their data.
//!
//! Everything is read lazily and bounds-checked: a damaged archive yields
//! fewer (or stranger) members, never a panic.
//!
//! The dialects are peers, each a module: [`coff`] (Microsoft's, which
//! `lib.exe` and `llvm-lib` write, and the symbols they index for each
//! member, [`coff::symbols`]), [`gnu`] (and thin archives), [`bsd`], and
//! [`darwin`] (BSD's, as Darwin's tools write it). [`unix`] is the GNU
//! `ar` and `llvm-ar` way of writing any of them (and `llvm-ar`'s COFF
//! one), with the symbols those tools index ([`unix::symbols`]). What
//! every dialect's members have ([`Fields`], and the index's
//! [`IndexSymbol`]s) is here, with the reader.
//!
//! The container (reading, laying out, and writing archives) knows no
//! object format: it is given its members' bytes and the index's symbols.
//! The index rules compute those symbols from the members through the
//! common object view (`turbonop_object::ObjectView`), generic over it, so
//! that a member read in place, or a model of it being edited
//! (`turbonop_object_any::AnyModel`), is indexed alike; a member's bytes
//! are read with `turbonop-object-any` (`AnyObject`), and COFF's import
//! and LTCG objects, the Microsoft dialect's own kinds of member, with
//! `turbonop-coff-object`. Both dialects' `Contents` make their index again
//! from their members (`reindex`, `set_index`), after a member is
//! replaced.
//!
//! # Evidence
//!
//! Covers reading every dialect (GNU, Microsoft, BSD, Darwin, thin),
//! writing each as `lib.exe`, `llvm-lib`, GNU `ar`, and `llvm-ar` write it,
//! and each tool's index computed from the members. Leaves out: reading
//! the members themselves (the object crates' work, through the view),
//! WebAssembly members in `llvm-ar`'s index (refused: "not modeled"), and
//! LTCG objects' IL symbols in `lib.exe`'s (turbonop-lib's).
//!
//! Its oracles, and how they're checked:
//!
//! - `lib.exe` and `dumpbin` (MSVC): `tests/tools.rs` (CI) reads testdata's
//!   libraries as `lib /list` and `dumpbin /linkermember:2`, saved beside
//!   them, say (`libraries_read_as_lib_and_dumpbin_say`,
//!   `import_library_members_name_their_dll`); `tests/write.rs` (CI)
//!   writes the libraries that `lib.exe` (with and without `/Brepro`) and
//!   `llvm-lib` made back byte for byte, each with the index the tool that
//!   made it computes (`every_library_writes_back_as_it_was`,
//!   `reindexed_libraries_are_as_they_were`, and a test a fact).
//! - GNU `ar` and `llvm-ar`: `tests/unix.rs` (CI) checks the claims of
//!   docs/clean-room/ar-format.md (the bytes each tool writes and the
//!   symbols it indexes, measured by tools/clean-room/ar's experiments), a
//!   test per group of claims (`f1_f3_f15_f17_headers_names_and_order`
//!   and on).
//! - Every library the tools wrote: `examples/roundtrip.rs` and
//!   `examples/roundtrip_unix.rs` (private: the LLVM corpora's, the
//!   Windows SDK's and MSVC 14.52's 1,851 libraries, the clang build's 265
//!   archives; see docs/turbonop-lib.md) write each back byte for byte and
//!   compute its index from the members; turbonop-lib's comparisons with the
//!   tools themselves are in #140 (private).
//! - The reader's and writers' parts: the unit tests (`src/tests.rs`,
//!   `src/coff/tests.rs`, `src/coff/symbols/tests.rs`).
//! - Damage: the `archive-write` fuzz target (archives read and written
//!   again in each dialect, and built from a recipe and read back), and
//!   `archive`, `coff-model`, `elf-model`, `macho-model`, and `object-view`
//!   (which read archives' members), their fixed findings replayed by
//!   apps/fuzz's `regressions` test (CI).

#![no_std]
#![warn(missing_docs)]

#[cfg(test)]
use turbonop_global_alloc as _;

extern crate alloc;

pub mod bsd;
pub mod coff;
pub mod darwin;
pub mod gnu;
pub mod unix;

use alloc::borrow::Cow;
use alloc::vec::Vec;

use turbonop_core::{Error, ErrorKind, Result};

/// The signature of a regular archive.
pub const MAGIC: &[u8; 8] = b"!<arch>\n";
/// The signature of a thin archive.
pub const THIN_MAGIC: &[u8; 8] = b"!<thin>\n";
/// The size of a member header.
pub const HEADER_SIZE: u64 = HEADER_LEN as u64;
/// The size of a member header, as a length.
pub const HEADER_LEN: usize = header::TERMINATOR.end;

/// Where each field of a member header is. Each holds text, left-aligned
/// and padded with spaces.
pub mod header {
    use core::ops::Range;

    /// The member's name (or a reference to it).
    pub const NAME: Range<usize> = 0..16;
    /// The date, in seconds since 1970.
    pub const DATE: Range<usize> = 16..28;
    /// The owner's user ID.
    pub const UID: Range<usize> = 28..34;
    /// The group ID.
    pub const GID: Range<usize> = 34..40;
    /// The mode, in octal.
    pub const MODE: Range<usize> = 40..48;
    /// The data's size, in decimal.
    pub const SIZE: Range<usize> = 48..58;
    /// `` `\n ``, which ends every header.
    pub const TERMINATOR: Range<usize> = 58..60;
    /// What [`TERMINATOR`] holds.
    pub const TERMINATOR_TEXT: &[u8; 2] = b"`\n";
    /// The largest size the size field holds: ten decimal digits.
    pub const MAX_SIZE: u64 = 9_999_999_999;
    /// The longest name stored in the name field itself (`name/`: with
    /// its `/`, which fills the field).
    pub const MAX_SHORT_NAME: usize = len(NAME) - 1;

    /// The length of a field.
    pub const fn len(field: Range<usize>) -> usize {
        field.end - field.start
    }
}

/// The names of an archive's tables, as their headers hold them.
pub mod table_name {
    /// GNU's index, and each of Microsoft's two linker members.
    pub const SYMBOL_TABLE: &[u8] = b"/";
    /// GNU's 64-bit index.
    pub const SYMBOL_TABLE_64: &[u8] = b"/SYM64/";
    /// The long names.
    pub const LONG_NAMES: &[u8] = b"//";
    /// Microsoft's ARM64EC symbol table.
    pub const EC_SYMBOLS: &[u8] = b"/<ECSYMBOLS>/";
    /// An import library's table of type hashes, for Extended Flow Guard.
    pub const XFG_HASH_MAP: &[u8] = b"/<XFGHASHMAP>/";
    /// BSD's index (what each of its names starts with).
    pub const BSD_SYMBOL_TABLE: &[u8] = b"__.SYMDEF";
    /// BSD's index, its symbols sorted.
    pub const BSD_SYMBOL_TABLE_SORTED: &[u8] = b"__.SYMDEF SORTED";
    /// BSD's 64-bit index.
    pub const BSD_SYMBOL_TABLE_64: &[u8] = b"__.SYMDEF_64";
    /// BSD's 64-bit index, its symbols sorted.
    pub const BSD_SYMBOL_TABLE_64_SORTED: &[u8] = b"__.SYMDEF_64 SORTED";
}

/// The most symbols a table's count makes room for before they're read: a
/// damaged count can't ask for more.
const MAX_PREALLOCATED_SYMBOLS: usize = 1 << 20;

/// At most this many members are read.
const MAX_MEMBERS: usize = 1 << 22;

/// The most tables looked through for the long names (an archive's tables
/// come before its files, and there are at most five of them: two linker
/// members, the long names, `/<ECSYMBOLS>/` and `/<XFGHASHMAP>/`).
const MAX_TABLES: usize = 8;

/// What a member is.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum MemberKind {
    /// A file in the archive (an object, an import object, ...).
    File,
    /// A symbol table (GNU `/` or `/SYM64/`, Microsoft's first or second
    /// linker member, BSD `__.SYMDEF*`).
    SymbolTable,
    /// Microsoft's ARM64EC symbol table (`/<ECSYMBOLS>/`).
    EcSymbolTable,
    /// The table of an import library's functions' type hashes, for Extended
    /// Flow Guard (`/<XFGHASHMAP>/`): 12 bytes for each, its member's header
    /// offset and its hash (both little-endian). `lib.exe` leaves it out of
    /// the libraries it makes from one that has it.
    XfgHashMap,
    /// The long-name table (`//`).
    LongNames,
}

/// One member of an archive.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Member<'data> {
    /// A file, or one of the archive's tables.
    pub kind: MemberKind,
    /// The member's name: the file name for files (long names resolved,
    /// the trailing `/` removed), or the table's raw name.
    pub name: Cow<'data, [u8]>,
    /// The header's offset in the archive.
    pub header_offset: u64,
    /// The data's offset in the archive (after a BSD name), and the data.
    /// For a thin archive's files, the data is not in the archive and is
    /// empty.
    pub data_offset: u64,
    /// Its data (empty for a thin archive's files).
    pub data: &'data [u8],
    /// The size the header gives (BSD names included).
    pub size: u64,
    /// The header's time stamp, owner, group, and mode fields, as text.
    pub date: &'data [u8],
    /// The owner's user ID field.
    pub uid: &'data [u8],
    /// The group ID field.
    pub gid: &'data [u8],
    /// The mode (octal) field.
    pub mode: &'data [u8],
    /// In a GNU thin archive, for a member of another (regular) archive:
    /// the offset of its header in that archive, which [`name`](Self::name)
    /// names (the header's name field is `/<long name offset>:<offset>`).
    pub origin: Option<u64>,
}

impl Member<'_> {
    /// The offset just past the member, including its padding byte.
    pub fn end(&self) -> u64 {
        let end = self.data_offset + self.data.len() as u64;
        end + (end & 1)
    }
}

/// A member header's date, owner, group, and mode fields: the text each
/// holds, left-aligned and padded with spaces.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Fields {
    date: [u8; header::len(header::DATE)],
    uid: [u8; header::len(header::UID)],
    gid: [u8; header::len(header::GID)],
    mode: [u8; header::len(header::MODE)],
}

/// `text` padded with spaces to a field of `N` bytes; `None` if it is
/// longer.
fn field<const N: usize>(text: &[u8]) -> Option<[u8; N]> {
    if text.len() > N {
        return None;
    }
    let mut padded = [b' '; N];
    padded[..text.len()].copy_from_slice(text);
    Some(padded)
}

/// The digits of `number` in decimal (or, with `radix` 8, octal), and how many
/// there are.
pub(crate) fn digits(number: u64, radix: u64) -> ([u8; 20], usize) {
    let mut text = [0u8; 20];
    let mut at = text.len();
    let mut rest = number;
    loop {
        at -= 1;
        // (A digit is less than the radix, at most 10.)
        text[at] = b'0' + u8::try_from(rest % radix).unwrap_or(0);
        rest /= radix;
        if rest == 0 {
            break;
        }
    }
    let len = text.len() - at;
    text.copy_within(at.., 0);
    (text, len)
}

impl Fields {
    /// Every field blank, as `llvm-lib` writes the long names' header.
    pub const BLANK: Fields = Fields {
        date: [b' '; header::len(header::DATE)],
        uid: [b' '; header::len(header::UID)],
        gid: [b' '; header::len(header::GID)],
        mode: [b' '; header::len(header::MODE)],
    };

    /// The fields holding this text; `None` if one is too long for its
    /// field (12, 6, 6, and 8 bytes).
    pub fn new(date: &[u8], uid: &[u8], gid: &[u8], mode: &[u8]) -> Option<Self> {
        Some(Self {
            date: field(date)?,
            uid: field(uid)?,
            gid: field(gid)?,
            mode: field(mode)?,
        })
    }

    /// A date in seconds since 1970, blank owner and group, and a mode (in
    /// octal), as `lib.exe` writes them.
    pub fn dated(date: u64, mode: u32) -> Self {
        let (date, date_len) = digits(date, 10);
        let (mode, mode_len) = digits(u64::from(mode), 8);
        // (20 digits don't fit a date's 12; such a date is cut.)
        Self::new(
            &date[..date_len.min(header::len(header::DATE))],
            b"",
            b"",
            &mode[..mode_len.min(header::len(header::MODE))],
        )
        .unwrap_or(Self::BLANK)
    }

    /// The fields a member read from an archive has (which the reader gives
    /// trimmed of their padding).
    pub fn of(member: &Member<'_>) -> Option<Self> {
        Self::new(member.date, member.uid, member.gid, member.mode)
    }

    /// The date field's text, without its padding.
    pub fn date(&self) -> &[u8] {
        trim(&self.date)
    }

    /// The owner field's text.
    pub fn uid(&self) -> &[u8] {
        trim(&self.uid)
    }

    /// The group field's text.
    pub fn gid(&self) -> &[u8] {
        trim(&self.gid)
    }

    /// The mode field's text.
    pub fn mode(&self) -> &[u8] {
        trim(&self.mode)
    }
}

/// One symbol of the index, and the member that defines it.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct IndexSymbol<'a> {
    /// The symbol's name.
    pub name: Cow<'a, [u8]>,
    /// Its member's position among the archive's members, from 0.
    pub member: u32,
}

/// An archive.
#[derive(Clone, Copy, Debug)]
pub struct Archive<'data> {
    data: &'data [u8],
    thin: bool,
}

/// A symbol and the archive offset of the header of the member that
/// defines it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ArchiveSymbol<'data> {
    /// The symbol's name.
    pub name: &'data [u8],
    /// The archive offset of its member's header.
    pub member: u64,
}

/// A header field's text, without its padding.
fn trim(field: &[u8]) -> &[u8] {
    let end = field
        .iter()
        .rposition(|&b| b != b' ')
        .map_or(0, |last| last + 1);
    &field[..end]
}

/// Paths as the host has them, for [`Archive::thin_member_path`] (the
/// crate is `no_std`: text, not `std::path`).
mod path {
    /// The host's separator.
    pub(crate) const SEPARATOR: char = if cfg!(windows) { '\\' } else { '/' };

    /// Whether `c` separates a path's parts: `/`, and on Windows `\` too.
    pub(crate) fn is_separator(c: char) -> bool {
        c == '/' || (cfg!(windows) && c == '\\')
    }

    /// The length of `path`'s drive (`C:`), on Windows.
    fn drive(path: &str) -> usize {
        match path.as_bytes() {
            [letter, b':', ..] if cfg!(windows) && letter.is_ascii_alphabetic() => 2,
            _ => 0,
        }
    }

    /// Whether `path` is absolute: on Windows a drive and a separator, or
    /// two separators (a share); elsewhere a leading `/`.
    pub(crate) fn is_absolute(path: &str) -> bool {
        let starts_separated = |text: &str| text.starts_with(is_separator);
        if cfg!(windows) {
            let drive = drive(path);
            (drive == 2 && starts_separated(&path[2..]))
                || (starts_separated(path) && starts_separated(&path[1..]))
        } else {
            path.starts_with('/')
        }
    }

    /// `path`'s directory (LLVM's `parent_path`): `path` without its last
    /// part and the separators before it, the root (`/`, `C:\`) or the
    /// drive (`C:`) kept; none if `path` is only a name.
    pub(crate) fn parent(path: &str) -> Option<&str> {
        let drive = drive(path);
        let rest = &path[drive..];
        match rest.rfind(is_separator) {
            Some(at) => {
                let end = rest[..at].trim_end_matches(is_separator).len();
                if end == 0 {
                    Some(&path[..drive + 1])
                } else {
                    Some(&path[..drive + end])
                }
            }
            None if drive > 0 => Some(&path[..drive]),
            None => None,
        }
    }
}

/// A header field's decimal number; `None` if it is blank or not one.
fn decimal(field: &[u8]) -> Option<u64> {
    let digits = trim(field);
    if digits.is_empty() {
        return None;
    }
    digits.iter().try_fold(0u64, |acc, &b| {
        if b.is_ascii_digit() {
            acc.checked_mul(10)?.checked_add(u64::from(b - b'0'))
        } else {
            None
        }
    })
}

impl<'data> Archive<'data> {
    /// Parses an archive (regular or thin).
    pub fn parse(data: &'data [u8]) -> Result<Self> {
        let thin = if data.starts_with(MAGIC) {
            false
        } else if data.starts_with(THIN_MAGIC) {
            true
        } else {
            return Err(Error::new(ErrorKind::BadMagic, 0, "archive signature"));
        };
        Ok(Self { data, thin })
    }

    /// Whether `data` starts like an archive.
    pub fn is_archive(data: &[u8]) -> bool {
        data.starts_with(MAGIC) || data.starts_with(THIN_MAGIC)
    }

    /// The archive's bytes.
    pub fn data(&self) -> &'data [u8] {
        self.data
    }

    /// Whether this is a thin archive.
    pub fn is_thin(&self) -> bool {
        self.thin
    }

    /// Where the file of a thin archive's member named `name` is, the
    /// archive being the file at `archive`: the name against the archive's
    /// directory, unless it's absolute (LLVM's `getFullName`). Absolute is
    /// the host's notion, as LLVM's is: a drive and a separator (`C:\`) or a
    /// share (`\\server`) on Windows, a leading `/` elsewhere. They're
    /// joined as LLVM's `append` joins: with the host's separator, unless
    /// the directory ends with one (the name's leading ones then dropped)
    /// or the name starts with one.
    pub fn thin_member_path(archive: &str, name: &[u8]) -> alloc::string::String {
        use alloc::string::ToString;
        let name = alloc::string::String::from_utf8_lossy(name);
        if path::is_absolute(&name) {
            return name.into_owned();
        }
        match path::parent(archive) {
            Some(dir) if dir.ends_with(path::is_separator) => {
                alloc::format!("{dir}{}", name.trim_start_matches(path::is_separator))
            }
            Some(dir) if name.starts_with(path::is_separator) => alloc::format!("{dir}{name}"),
            Some(dir) => alloc::format!("{dir}{}{name}", path::SEPARATOR),
            None => name.to_string(),
        }
    }

    /// Every member, tables included, in order.
    pub fn members(&self) -> impl Iterator<Item = Member<'data>> + 'data {
        self.members_from(MAGIC.len() as u64, &[])
    }

    /// The members from the one whose header is at `offset` on, in order
    /// (none if there's no header there).
    pub fn members_at(&self, offset: u64) -> impl Iterator<Item = Member<'data>> + 'data {
        let long_names = if offset < MAGIC.len() as u64 {
            &[][..]
        } else {
            self.long_names()
        };
        let offset = offset.max(MAGIC.len() as u64);
        self.members_from(offset, long_names)
    }

    /// The members from `offset` on, long names read from `long_names`
    /// until a long names member is met.
    fn members_from(
        &self,
        offset: u64,
        long_names: &'data [u8],
    ) -> impl Iterator<Item = Member<'data>> + 'data {
        let archive = *self;
        let mut offset = offset;
        let mut long_names = long_names;
        let mut count = 0usize;
        core::iter::from_fn(move || {
            if count >= MAX_MEMBERS {
                return None;
            }
            let member = archive.member_at(offset, long_names)?;
            if member.kind == MemberKind::LongNames {
                long_names = member.data;
            }
            count += 1;
            // Thin archives' file members have no data here.
            let next = if archive.thin && member.kind == MemberKind::File {
                member.header_offset + HEADER_SIZE
            } else {
                member.end()
            };
            if next <= offset {
                return None;
            }
            offset = next;
            Some(member)
        })
    }

    /// The file members.
    pub fn files(&self) -> impl Iterator<Item = Member<'data>> + 'data {
        self.members().filter(|m| m.kind == MemberKind::File)
    }

    /// The member whose header is at `offset` (as symbol tables give):
    /// read there, not found by a walk of the members before it.
    pub fn member_at_offset(&self, offset: u64) -> Option<Member<'data>> {
        if offset < MAGIC.len() as u64 {
            return None;
        }
        self.member_at(offset, self.long_names())
    }

    /// The long names member's data (empty if there's none): among the
    /// tables, which come before the files.
    fn long_names(&self) -> &'data [u8] {
        let mut offset = MAGIC.len() as u64;
        for _ in 0..MAX_TABLES {
            let Some(table) = self.member_at(offset, &[]) else {
                break;
            };
            match table.kind {
                MemberKind::LongNames => return table.data,
                MemberKind::File => break,
                _ => {}
            }
            if table.end() <= offset {
                break;
            }
            offset = table.end();
        }
        &[]
    }

    fn member_at(&self, offset: u64, long_names: &'data [u8]) -> Option<Member<'data>> {
        let start = usize::try_from(offset).ok()?;
        let header = self.data.get(start..start.checked_add(HEADER_LEN)?)?;
        if &header[header::TERMINATOR] != header::TERMINATOR_TEXT {
            return None;
        }
        let raw_name = &header[header::NAME];
        let date = trim(&header[header::DATE]);
        let uid = trim(&header[header::UID]);
        let gid = trim(&header[header::GID]);
        let mode = trim(&header[header::MODE]);
        let size = decimal(&header[header::SIZE])?;
        let body_offset = offset + HEADER_SIZE;
        let name_field = trim(raw_name);
        let mut origin = None;
        let (kind, name, name_len) = match name_field {
            table_name::SYMBOL_TABLE | table_name::SYMBOL_TABLE_64 => {
                (MemberKind::SymbolTable, Cow::Borrowed(name_field), 0)
            }
            table_name::LONG_NAMES => (MemberKind::LongNames, Cow::Borrowed(name_field), 0),
            table_name::EC_SYMBOLS => (MemberKind::EcSymbolTable, Cow::Borrowed(name_field), 0),
            table_name::XFG_HASH_MAP => (MemberKind::XfgHashMap, Cow::Borrowed(name_field), 0),
            table_name::BSD_SYMBOL_TABLE
            | table_name::BSD_SYMBOL_TABLE_SORTED
            | table_name::BSD_SYMBOL_TABLE_64
            | table_name::BSD_SYMBOL_TABLE_64_SORTED => {
                (MemberKind::SymbolTable, Cow::Borrowed(name_field), 0)
            }
            [b'#', b'1', b'/', digits @ ..] => {
                // BSD: the name is the first `len` bytes of the data.
                let len = decimal(digits)?;
                let start = usize::try_from(body_offset).ok()?;
                let stored = self
                    .data
                    .get(start..start.checked_add(usize::try_from(len).ok()?)?)?;
                let name = &stored[..stored.iter().position(|&b| b == 0).unwrap_or(stored.len())];
                let kind = if name.starts_with(table_name::BSD_SYMBOL_TABLE) {
                    MemberKind::SymbolTable
                } else {
                    MemberKind::File
                };
                (kind, Cow::Borrowed(name), len)
            }
            [b'/', digits @ ..] if digits.iter().all(u8::is_ascii_digit) && !digits.is_empty() => {
                // GNU/Microsoft long name: an offset into `//`, ending with
                // "/\n" (GNU) or NUL (Microsoft).
                let at = usize::try_from(decimal(digits)?).ok()?;
                let rest = long_names.get(at..).unwrap_or(&[]);
                let end = rest
                    .iter()
                    .position(|&b| b == b'\n' || b == 0)
                    .unwrap_or(rest.len());
                let name = &rest[..end];
                let name = name.strip_suffix(b"/").unwrap_or(name);
                (MemberKind::File, Cow::Borrowed(name), 0)
            }
            [b'/', rest @ ..]
                if self.thin
                    && let Some(colon) = rest.iter().position(|&b| b == b':')
                    && colon > 0
                    && let (Some(at), Some(header_offset)) =
                        (decimal(&rest[..colon]), decimal(&rest[colon + 1..])) =>
            {
                // GNU thin: a member of the regular archive the long name
                // names, its header at offset `o` in it.
                let at = usize::try_from(at).ok()?;
                let rest = long_names.get(at..).unwrap_or(&[]);
                let end = rest
                    .iter()
                    .position(|&b| b == b'\n' || b == 0)
                    .unwrap_or(rest.len());
                let name = &rest[..end];
                origin = Some(header_offset);
                (
                    MemberKind::File,
                    Cow::Borrowed(name.strip_suffix(b"/").unwrap_or(name)),
                    0,
                )
            }
            _ => {
                let name = name_field.strip_suffix(b"/").unwrap_or(name_field);
                (MemberKind::File, Cow::Borrowed(name), 0)
            }
        };
        let data_offset = body_offset + name_len;
        let data_len = size.checked_sub(name_len)?;
        let data = if self.thin && kind == MemberKind::File {
            &[][..]
        } else {
            let start = usize::try_from(data_offset).ok()?;
            let len = usize::try_from(data_len).ok()?;
            // A truncated member keeps what the archive has.
            let available = self.data.len().saturating_sub(start).min(len);
            self.data.get(start..start + available)?
        };
        Some(Member {
            kind,
            name,
            header_offset: offset,
            data_offset,
            data,
            size,
            date,
            uid,
            gid,
            mode,
            origin,
        })
    }

    /// The symbols of the archive's first symbol table, in its order, with
    /// the header offset of each one's member. Microsoft's second linker
    /// member, if present, is preferred (it indexes members by number).
    pub fn symbols(&self) -> Vec<ArchiveSymbol<'data>> {
        let tables: Vec<Member<'data>> = self
            .members()
            .take_while(|m| m.kind != MemberKind::File)
            .filter(|m| m.kind == MemberKind::SymbolTable)
            .collect();
        match tables.as_slice() {
            [] => Vec::new(),
            [first, second, ..]
                if &*first.name == table_name::SYMBOL_TABLE
                    && &*second.name == table_name::SYMBOL_TABLE =>
            {
                microsoft_second(second.data)
                    .unwrap_or_else(|| gnu(first.data, false).unwrap_or_default())
            }
            [table, ..] if &*table.name == table_name::SYMBOL_TABLE => {
                gnu(table.data, false).unwrap_or_default()
            }
            [table, ..] if &*table.name == table_name::SYMBOL_TABLE_64 => {
                gnu(table.data, true).unwrap_or_default()
            }
            [table, ..] => bsd(
                table.data,
                table.name.ends_with(b"_64") || table.name.ends_with(b"_64 SORTED"),
            )
            .unwrap_or_default(),
        }
    }
}

impl<'data> Archive<'data> {
    /// The tables before the first file, in order.
    fn tables(&self) -> Vec<Member<'data>> {
        self.members()
            .take_while(|m| m.kind != MemberKind::File)
            .collect()
    }

    /// Microsoft's (or GNU's) first linker member's symbols, in its order,
    /// each with its member's header offset; `None` without one.
    pub fn first_linker_member(&self) -> Option<Vec<ArchiveSymbol<'data>>> {
        let tables = self.tables();
        let first = tables
            .iter()
            .find(|m| &*m.name == table_name::SYMBOL_TABLE)?;
        gnu(first.data, false)
    }

    /// Microsoft's second linker member: the members' header offsets, and
    /// the symbols in its (sorted) order, each with its member's header
    /// offset; `None` without one.
    pub fn second_linker_member(&self) -> Option<(Vec<u64>, Vec<ArchiveSymbol<'data>>)> {
        let tables = self.tables();
        let second = tables
            .iter()
            .filter(|m| &*m.name == table_name::SYMBOL_TABLE)
            .nth(1)?;
        Some((member_offsets(second.data)?, microsoft_second(second.data)?))
    }

    /// `/<ECSYMBOLS>/`'s symbols (ARM64EC and ARM64X archives), in its
    /// (sorted) order, each with its member's header offset (from the
    /// second linker member's list); `None` without one.
    pub fn ec_symbols(&self) -> Option<Vec<ArchiveSymbol<'data>>> {
        let tables = self.tables();
        let ec = tables
            .iter()
            .find(|m| m.kind == MemberKind::EcSymbolTable)?;
        let second = tables
            .iter()
            .filter(|m| &*m.name == table_name::SYMBOL_TABLE)
            .nth(1)?;
        let offsets = member_offsets(second.data)?;
        let count = usize::try_from(turbonop_core::u32_le_at(ec.data, 0)?).ok()?;
        let indexes = ec.data.get(4..4usize.checked_add(count.checked_mul(2)?)?)?;
        let mut names = &ec.data[4 + count * 2..];
        let mut out = Vec::with_capacity(count.min(MAX_PREALLOCATED_SYMBOLS));
        for index in indexes.as_chunks::<2>().0 {
            let number = usize::from(u16::from_le_bytes(*index));
            let end = turbonop_core::find_nul(names)?;
            let member = *offsets.get(number.checked_sub(1)?)?;
            out.push(ArchiveSymbol {
                name: &names[..end],
                member,
            });
            names = &names[end + 1..];
        }
        Some(out)
    }
}

/// The member offsets of Microsoft's second linker member.
fn member_offsets(data: &[u8]) -> Option<Vec<u64>> {
    let count = usize::try_from(u32::from_le_bytes(data.get(..4)?.try_into().ok()?)).ok()?;
    let offsets = data.get(4..4usize.checked_add(count.checked_mul(4)?)?)?;
    Some(
        offsets
            .as_chunks::<4>()
            .0
            .iter()
            .map(|b| u64::from(u32::from_le_bytes(*b)))
            .collect(),
    )
}

/// GNU (and Microsoft's first linker member): a big-endian count, that many
/// big-endian member offsets (4 or 8 bytes), then NUL-terminated names.
fn gnu(data: &[u8], wide: bool) -> Option<Vec<ArchiveSymbol<'_>>> {
    let width = if wide { 8 } else { 4 };
    let big_endian = |bytes: &[u8]| -> u64 {
        bytes
            .iter()
            .fold(0u64, |value, &byte| (value << 8) | u64::from(byte))
    };
    let count = usize::try_from(big_endian(data.get(..width)?)).ok()?;
    let offsets = data.get(width..width.checked_add(count.checked_mul(width)?)?)?;
    let mut names = &data[width + count * width..];
    let mut out = Vec::with_capacity(count.min(MAX_PREALLOCATED_SYMBOLS));
    for offset in offsets.chunks_exact(width) {
        let end = turbonop_core::find_nul(names)?;
        out.push(ArchiveSymbol {
            name: &names[..end],
            member: big_endian(offset),
        });
        names = &names[end + 1..];
    }
    Some(out)
}

/// Microsoft's second linker member: a little-endian member count, member
/// offsets, a symbol count, 1-based 16-bit member indexes, then names.
fn microsoft_second(data: &[u8]) -> Option<Vec<ArchiveSymbol<'_>>> {
    let u32_at = |at: usize| turbonop_core::u32_le_at(data, at);
    let member_count = usize::try_from(u32_at(0)?).ok()?;
    let offsets_end = 4usize.checked_add(member_count.checked_mul(4)?)?;
    let offsets = data.get(4..offsets_end)?;
    let symbol_count = usize::try_from(u32_at(offsets_end)?).ok()?;
    let indexes_start = offsets_end + 4;
    let indexes =
        data.get(indexes_start..indexes_start.checked_add(symbol_count.checked_mul(2)?)?)?;
    let mut names = &data[indexes_start + symbol_count * 2..];
    let mut out = Vec::with_capacity(symbol_count.min(MAX_PREALLOCATED_SYMBOLS));
    for index in indexes.as_chunks::<2>().0 {
        let number = usize::from(u16::from_le_bytes(*index));
        let end = turbonop_core::find_nul(names)?;
        let member = number
            .checked_sub(1)
            .and_then(|k| turbonop_core::u32_le_at(offsets, k * 4))
            .map(u64::from)?;
        out.push(ArchiveSymbol {
            name: &names[..end],
            member,
        });
        names = &names[end + 1..];
    }
    Some(out)
}

/// BSD `__.SYMDEF`: a byte count of `ranlib` entries (name offset, member
/// offset; 4 or 8 bytes each), the entries, a string-table byte count, and
/// the strings. Little-endian (as Darwin writes them).
fn bsd(data: &[u8], wide: bool) -> Option<Vec<ArchiveSymbol<'_>>> {
    let width = if wide { 8 } else { 4 };
    let little_endian = |bytes: &[u8]| -> u64 {
        bytes
            .iter()
            .rev()
            .fold(0u64, |value, &byte| (value << 8) | u64::from(byte))
    };
    let ranlib_bytes = usize::try_from(little_endian(data.get(..width)?)).ok()?;
    let entries = data.get(width..width.checked_add(ranlib_bytes)?)?;
    let strings_start = width + ranlib_bytes;
    let strings_len = usize::try_from(little_endian(
        data.get(strings_start..strings_start + width)?,
    ))
    .ok()?;
    let strings = data.get(strings_start + width..)?;
    let strings = &strings[..strings_len.min(strings.len())];
    let mut out = Vec::new();
    for entry in entries.chunks_exact(2 * width) {
        let name_at = usize::try_from(little_endian(&entry[..width])).ok()?;
        let member = little_endian(&entry[width..]);
        let rest = strings.get(name_at..)?;
        let end = turbonop_core::find_nul(rest).unwrap_or(rest.len());
        out.push(ArchiveSymbol {
            name: &rest[..end],
            member,
        });
    }
    Some(out)
}

#[cfg(test)]
mod tests;

//! Unix archives (`.a`) as GNU `ar` 2.46 and `llvm-ar` 24 write them, byte
//! for byte, in each dialect they write; and read back.
//!
//! Written from the clean-room specification `docs/clean-room/ar-format.md`
//! (whose claims, `F1`, `F2`, ..., are cited below) and, for `llvm-ar`, from
//! LLVM's sources (see Provenance).
//!
//! **Dialects** ([`Dialect`]), peers, each the crate's module:
//!
//! - [`gnu`]: GNU and System V (`name/`, `//` long names, a big-endian `/`
//!   or `/SYM64/` index), and thin archives (`!<thin>\n`). Both tools write
//!   it, identically but for the differences [`Archiver`] lists.
//! - [`bsd`]: `#1/<length>` names before each member's data, and a
//!   little-endian `__.SYMDEF` (`llvm-ar --format=bsd`).
//! - [`darwin`](crate::darwin): BSD's, each member's data padded to 8 bytes, the index
//!   always there (`__.SYMDEF`, or `__.SYMDEF_64`), and in deterministic
//!   mode, a name's copies dated 1, 2, ... (`llvm-ar --format=darwin`).
//! - [`coff`]: `llvm-ar`'s for COFF members: Microsoft's two linker
//!   members (written by [`coff`]'s writer, `llvm-ar`'s way:
//!   `coff::unix`).
//!
//! **Writing** is in two steps: [`layout`] works out every header, table,
//! and offset from the members' names, header fields, and sizes (and the
//! index's symbols), without their data; [`Layout`] then gives the bytes
//! before the first member and each member's header and padding, so that
//! a caller can write the archive from the members' own bytes (mapped
//! files) without gathering it. [`write()`] does both into memory.
//!
//! **The index** is given as the symbols of each member, in order
//! ([`IndexSymbol`]); [`symbols`] computes which symbols each tool lists for
//! a member. `None` means that no member is an object (F27): no index, but
//! for Darwin's (F44); `Some` with no symbols, objects without any (F28,
//! F22: GNU `ar` writes a count of 0, `llvm-ar` three NULs after it).
//! [`Options::index`] off is `S`: no index at all.
//!
//! **Reading**: [`Contents::read`] takes an archive apart into what
//! [`write()`] takes, so that an archive can be written again.
//!
//! # Provenance
//!
//! `llvm-ar`'s conventions follow LLVM 24 (llvm-project `c74b358f44c3`),
//! `llvm/lib/Object/ArchiveWriter.cpp`: `writeArchiveToStream` (when the
//! 64-bit index is chosen, and the dialects' fallbacks), `computeMemberData`
//! (padding, unique timestamps, long names written once, the three NULs of
//! an index without symbols), `printBSDMemberHeader` (names padded from the
//! start of the members, not of the file), `computeSymbolTableSize` and
//! `writeSymbolTable`. See LICENSE-LLVM.

use alloc::vec;
use alloc::vec::Vec;
use core::fmt;

mod read;
pub mod symbols;

pub use read::{Contents, ReadError};

use crate::{Fields, IndexSymbol, bsd, coff, gnu, header};

/// The size of a member header.
pub const HEADER_LEN: usize = crate::HEADER_LEN;

/// Whose conventions to write: the two tools write the same bytes for the
/// same members (F5) but for these.
///
/// | | GNU `ar` | `llvm-ar` |
/// |---|---|---|
/// | an index of no symbols (F22) | count 0 (4 bytes) | count 0 and three NULs (8 bytes) |
/// | `/SYM64/`'s padding (F23) | to 8 bytes | to 2 |
/// | when `/SYM64/` is written (F24) | an indexed member's header past 4 GiB | the last member's header past 4 GiB (or `SYM64_THRESHOLD`) |
/// | a long name that repeats (F18) | in `//` each time | once |
/// | dialects | GNU (and thin) | GNU (and thin), BSD, Darwin, COFF |
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Archiver {
    /// GNU `ar` (and `ranlib`) 2.46.
    GnuAr,
    /// `llvm-ar` (and `llvm-ranlib`) 24.
    LlvmAr,
}

/// An archive's dialect: how its members are named and its index laid
/// out.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Dialect {
    /// GNU and System V (see [`gnu`]); thin archives are of this dialect.
    Gnu,
    /// BSD (see [`bsd`]).
    Bsd,
    /// Darwin (see [`darwin`](crate::darwin)).
    Darwin,
    /// `llvm-ar`'s COFF dialect (see [`coff`]).
    Coff,
}

/// How to write an archive.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Options {
    /// Whose conventions.
    pub archiver: Archiver,
    /// The dialect.
    pub dialect: Dialect,
    /// A thin archive (GNU dialect only): members' data stays in their
    /// files.
    pub thin: bool,
    /// Whether to write an index (`S` turns it off).
    pub index: bool,
    /// Deterministic mode (`D`, both tools' default): the index is dated
    /// 0, and (`llvm-ar`, Darwin) a name's copies are dated 1, 2, ...
    pub deterministic: bool,
    /// The index's date out of deterministic mode (`U`): the time now, in
    /// seconds since 1970 (F11).
    pub now: i64,
    /// `llvm-ar`'s `SYM64_THRESHOLD` (F24): the offset from which the
    /// 64-bit index is written, in place of 2^32.
    pub sym64_threshold: Option<u64>,
}

impl Options {
    /// Deterministic, with an index, not thin.
    pub fn new(archiver: Archiver, dialect: Dialect) -> Self {
        Self {
            archiver,
            dialect,
            thin: false,
            index: true,
            deterministic: true,
            now: 0,
            sym64_threshold: None,
        }
    }

    /// The date of the index's header.
    pub(crate) fn index_date(&self) -> i64 {
        if self.deterministic { 0 } else { self.now }
    }
}

/// One member to write, without its data.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Entry<'a> {
    /// Its name, as stored: a file's base name, or (GNU `ar` with `P`) its
    /// path, or in a thin archive, the path to its file from the archive's
    /// directory.
    pub name: &'a [u8],
    /// In a GNU thin archive, a member of a regular archive (which `name`
    /// names): the offset of its header in that archive (F56).
    pub origin: Option<u64>,
    /// Its header's date, owner, group, and mode fields.
    pub fields: Fields,
    /// Its data's size (a thin member's: its file's).
    pub size: u64,
}

/// One member to write, with its data (none in a thin archive).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NewMember<'a> {
    /// What its header says.
    pub entry: Entry<'a>,
    /// Its data.
    pub data: &'a [u8],
}

/// Why an archive can't be written.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum WriteError {
    /// Only the GNU dialect has thin archives (F47).
    ThinDialect,
    /// GNU `ar` writes only the GNU dialect.
    Dialect,
    /// A member's name can't be stored (it is empty, as the index's would
    /// be, holds a newline or a NUL, which end a long name, or is too long
    /// for the header; BSD's and Darwin's: holds a NUL, or starts
    /// `__.SYMDEF`, as the index's does).
    BadName {
        /// The member's position.
        member: usize,
    },
    /// A symbol's name holds a NUL.
    BadSymbol {
        /// Its position in the index's list.
        symbol: usize,
    },
    /// A symbol names a member that isn't there, or the symbols aren't in
    /// member order.
    NoSuchMember {
        /// Its position in the index's list.
        symbol: usize,
    },
    /// A member's size doesn't fit its header's ten digits (in the BSD
    /// and Darwin dialects, with its name and padding counted in).
    MemberTooLarge {
        /// The member's position.
        member: usize,
    },
    /// The COFF dialect's writer refused.
    Coff(crate::coff::WriteError),
}

impl fmt::Display for WriteError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            WriteError::ThinDialect => f.write_str("only the gnu format has a thin mode"),
            WriteError::Dialect => f.write_str("GNU ar writes only the GNU dialect"),
            WriteError::BadName { member } => write!(f, "member {member}'s name can't be stored"),
            WriteError::BadSymbol { symbol } => write!(f, "symbol {symbol}'s name holds a NUL"),
            WriteError::NoSuchMember { symbol } => {
                write!(f, "symbol {symbol} names no member in order")
            }
            WriteError::MemberTooLarge { member } => {
                write!(f, "File member {member} exceeds size limit")
            }
            WriteError::Coff(e) => write!(f, "{e}"),
        }
    }
}

impl core::error::Error for WriteError {}

/// Where one member goes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Placed {
    /// Its header (and a BSD name after it).
    pub(crate) header: Vec<u8>,
    /// Its data's size (0 for a thin member).
    pub(crate) data: u64,
    /// How many padding bytes (`\n`) follow the data.
    pub(crate) padding: u8,
    /// The header's offset.
    pub(crate) offset: u64,
}

/// An archive laid out: the bytes before the first member (the signature,
/// the index, the long names), and each member's header, data size, and
/// padding.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Layout {
    pub(crate) head: Vec<u8>,
    pub(crate) members: Vec<Placed>,
    pub(crate) size: u64,
}

/// 4 GiB: the offset from which an index's offsets need 64 bits (unless
/// `llvm-ar`'s `SYM64_THRESHOLD` says otherwise, F24).
pub(crate) const FOUR_GIB: u64 = 1 << 32;

/// The padding bytes after members' data: newlines.
pub(crate) const NEWLINES: [u8; 8] = [b'\n'; 8];

impl Layout {
    /// The archive's size.
    pub fn size(&self) -> u64 {
        self.size
    }

    /// The bytes before the first member.
    pub fn head(&self) -> &[u8] {
        &self.head
    }

    /// The number of members.
    pub fn len(&self) -> usize {
        self.members.len()
    }

    /// Whether there are no members.
    pub fn is_empty(&self) -> bool {
        self.members.is_empty()
    }

    /// Member `i`'s header's offset.
    pub fn offset(&self, i: usize) -> u64 {
        self.members[i].offset
    }

    /// Member `i`'s header (with a BSD name, the name and its padding).
    pub fn header(&self, i: usize) -> &[u8] {
        &self.members[i].header
    }

    /// The size of member `i`'s data in the archive (0 in a thin one).
    pub fn data_size(&self, i: usize) -> u64 {
        self.members[i].data
    }

    /// The padding after member `i`'s data.
    pub fn padding(&self, i: usize) -> &'static [u8] {
        &NEWLINES[..usize::from(self.members[i].padding)]
    }

    /// Member `i`'s bytes in the archive: header, data, and padding.
    pub fn span(&self, i: usize) -> u64 {
        let member = &self.members[i];
        member.header.len() as u64 + member.data + u64::from(member.padding)
    }

    /// The archive, each member's data from `data` (which must be the
    /// size laid out; a thin member's is not written).
    pub fn to_vec<'d>(&self, mut data: impl FnMut(usize) -> &'d [u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(usize::try_from(self.size).unwrap_or(0));
        out.extend_from_slice(&self.head);
        for (i, m) in self.members.iter().enumerate() {
            out.extend_from_slice(&m.header);
            if m.data > 0 {
                out.extend_from_slice(data(i));
            }
            out.extend_from_slice(self.padding(i));
        }
        out
    }
}

/// Appends `n` in decimal.
pub(crate) fn decimal(out: &mut Vec<u8>, n: u64) {
    let mut buf = [0u8; 20];
    let mut at = buf.len();
    let mut n = n;
    loop {
        at -= 1;
        buf[at] = b'0' + u8::try_from(n % 10).unwrap_or(0);
        n /= 10;
        if n == 0 {
            break;
        }
    }
    out.extend_from_slice(&buf[at..]);
}

/// Appends a signed `n` in decimal.
pub(crate) fn signed(out: &mut Vec<u8>, n: i64) {
    if n < 0 {
        out.push(b'-');
    }
    decimal(out, n.unsigned_abs());
}

/// Pads `out` with spaces from `start` to `width` bytes.
pub(crate) fn pad_to(out: &mut Vec<u8>, start: usize, width: usize) {
    while out.len() < start + width {
        out.push(b' ');
    }
}

/// A 60-byte member header: `name` (already as stored), `fields`, `size`.
pub(crate) fn header(out: &mut Vec<u8>, name: &[u8], fields: &Fields, size: u64) {
    let start = out.len();
    let name_len = header::len(header::NAME);
    out.extend_from_slice(&name[..name.len().min(name_len)]);
    pad_to(out, start, name_len);
    for (text, field) in [
        (fields.date(), header::DATE),
        (fields.uid(), header::UID),
        (fields.gid(), header::GID),
        (fields.mode(), header::MODE),
    ] {
        let at = out.len();
        out.extend_from_slice(text);
        pad_to(out, at, header::len(field));
    }
    let at = out.len();
    decimal(out, size);
    pad_to(out, at, header::len(header::SIZE));
    out.extend_from_slice(header::TERMINATOR_TEXT);
}

/// A table's header fields: its date, owner 0, group 0, mode 0 (F8, F11).
pub(crate) fn table_fields(date: i64) -> Fields {
    let mut d = Vec::new();
    signed(&mut d, date);
    Fields::new(&d, b"0", b"0", b"0").unwrap_or(Fields::BLANK)
}

/// Checks the symbols name members in order, and hold no NUL.
fn check_symbols(symbols: &[IndexSymbol<'_>], members: usize) -> Result<(), WriteError> {
    let mut last = 0u32;
    for (i, s) in symbols.iter().enumerate() {
        if s.member as usize >= members || s.member < last {
            return Err(WriteError::NoSuchMember { symbol: i });
        }
        if s.name.contains(&0) {
            return Err(WriteError::BadSymbol { symbol: i });
        }
        last = s.member;
    }
    Ok(())
}

/// Lays out an archive of `entries`, in this order, with the index's
/// `symbols` (each member's in order; `None`: no member is an object), as
/// `options` say.
pub fn layout(
    entries: &[Entry<'_>],
    symbols: Option<&[IndexSymbol<'_>]>,
    options: &Options,
) -> Result<Layout, WriteError> {
    if let Some(s) = symbols {
        check_symbols(s, entries.len())?;
    }
    for (i, e) in entries.iter().enumerate() {
        if e.size > header::MAX_SIZE {
            return Err(WriteError::MemberTooLarge { member: i });
        }
    }
    if options.thin && options.dialect != Dialect::Gnu {
        return Err(WriteError::ThinDialect);
    }
    if options.archiver == Archiver::GnuAr && options.dialect != Dialect::Gnu {
        return Err(WriteError::Dialect);
    }
    match options.dialect {
        Dialect::Gnu => gnu::layout(entries, symbols, options),
        Dialect::Bsd | Dialect::Darwin => bsd::layout(entries, symbols, options),
        Dialect::Coff => coff::unix::layout(entries, symbols, options),
    }
}

/// Writes an archive of `members` into memory (see [`layout`]).
pub fn write(
    members: &[NewMember<'_>],
    symbols: Option<&[IndexSymbol<'_>]>,
    options: &Options,
) -> Result<Vec<u8>, WriteError> {
    let entries: Vec<Entry<'_>> = members.iter().map(|m| m.entry).collect();
    let laid_out = layout(&entries, symbols, options)?;
    Ok(laid_out.to_vec(|i| members[i].data))
}

/// The members' symbols grouped by member: for each, its symbols' names.
pub(crate) fn by_member<'s, 'a>(
    symbols: &'s [IndexSymbol<'a>],
    members: usize,
) -> Vec<&'s [IndexSymbol<'a>]> {
    let mut out = vec![&symbols[..0]; members];
    let mut at = 0;
    while at < symbols.len() {
        let member = symbols[at].member as usize;
        let end = at
            + symbols[at..]
                .iter()
                .take_while(|s| s.member as usize == member)
                .count();
        out[member] = &symbols[at..end];
        at = end;
    }
    out
}

/// The members' offsets from the first member's header (each one's after
/// the spans before it), and the last one's (0 without members).
pub(crate) fn relative_offsets(members: &[Placed]) -> (Vec<u64>, u64) {
    let mut at = 0u64;
    let mut out = Vec::with_capacity(members.len());
    for m in members {
        out.push(at);
        at += m.header.len() as u64 + m.data + u64::from(m.padding);
    }
    let last = out.last().copied().unwrap_or(0);
    (out, last)
}

/// Places the members after `head`.
pub(crate) fn finish(head: Vec<u8>, mut members: Vec<Placed>) -> Layout {
    let mut at = head.len() as u64;
    for m in &mut members {
        m.offset = at;
        at += m.header.len() as u64 + m.data + u64::from(m.padding);
    }
    Layout {
        head,
        members,
        size: at,
    }
}

/// The index's names, each NUL-terminated, and each symbol's name's
/// offset among them; with `llvm-ar`'s three NULs for an index of objects
/// without symbols (F22).
pub(crate) fn index_names(symbols: &[IndexSymbol<'_>], archiver: Archiver) -> (Vec<u8>, Vec<u64>) {
    let mut names = Vec::with_capacity(symbols.iter().map(|s| s.name.len() + 1).sum());
    let mut at = Vec::with_capacity(symbols.len());
    for s in symbols {
        at.push(names.len() as u64);
        names.extend_from_slice(&s.name);
        names.push(0);
    }
    if names.is_empty() && archiver == Archiver::LlvmAr {
        names.extend_from_slice(&[0, 0, 0]);
    }
    (names, at)
}

/// `n` rounded up to a multiple of `align`.
pub(crate) fn align_up(n: u64, align: u64) -> u64 {
    n.div_ceil(align) * align
}

//! Microsoft's dialect, COFF's (`.lib`): written byte for byte as
//! `lib.exe` (MSVC 14.52) and `llvm-lib` (LLVM 24) write it, and the
//! symbols they index for each member ([`symbols`]).
//!
//! An archive is `!<arch>\n`, then, in this order:
//!
//! 1. The **first linker member** (`/`): a big-endian symbol count, each
//!    symbol's member header offset (big-endian, 32-bit), then the
//!    NUL-terminated names. Its order is the writer's: `lib.exe` lists the
//!    members in archive order with each member's symbols sorted, and
//!    `llvm-lib` keeps each member's symbol-table order (see [`Tool`]). An
//!    import library from `lib /DEF` lists the members in the `.def`
//!    file's order instead.
//! 2. The **second linker member** (`/`): a little-endian member count, the
//!    members' header offsets, the symbol count, each symbol's 1-based
//!    member number (16-bit), then the names, sorted by their bytes
//!    (unsigned, a shorter name before any it begins).
//! 3. The **long names** (`//`), if a member's name doesn't fit its header:
//!    each NUL-terminated, in member order, each distinct name once.
//! 4. `/<ECSYMBOLS>/`, in ARM64EC and ARM64X archives: a little-endian
//!    count, 16-bit member numbers, and names, sorted as in the second
//!    linker member. It indexes the members' EC symbols, which the linker
//!    members don't.
//! 5. The members, each a 60-byte header (name, date, owner, group, mode,
//!    and size, as left-aligned text padded with spaces, then `` `\n``) and
//!    its data, then `\n` if the data's length is odd. A name of up to 15
//!    bytes (without `/`) is stored as `name/`; a longer one as `/offset`
//!    into the long names.
//!
//! Each symbol name appears once in the index, for the first member (in
//! the writer's order) that defines it, except that `lib.exe` lets a later
//! member supersede a common symbol. [`Index::build`] drops the rest, as
//! both tools do (`lib.exe` warns LNK4006 of two definitions).
//!
//! The header fields each tool writes (measured with MSVC 14.52's `lib.exe`
//! and LLVM 24's `llvm-lib`) are in [`Style`]. The tables' padding differs
//! too: `lib.exe` gives a table's exact size and pads it with `\n` after,
//! as for any member; `llvm-lib` pads the linker members and
//! `/<ECSYMBOLS>/` to an even size with NULs, and the long names with
//! `\n`, inside the size.
//!
//! **Limits.** Member offsets are 32-bit and member numbers 16-bit:
//!
//! - `lib.exe` refuses a library larger than 0xFFFFFFFF bytes (LNK1248:
//!   "too large (1130003AC): the limit is FFFFFFFF")
//!   and one of more than 65,535 members (LNK1189: "an import library can't
//!   hold more than 65535 objects").
//! - `llvm-lib` writes the Microsoft dialect over 4 GiB as long as every
//!   member's header offset fits in 32 bits. `link.exe` rejects such a
//!   library (LNK1127, "a damaged library", for 4.3 GiB of four
//!   members); `lld-link` links against it. When an offset doesn't fit, it
//!   writes a GNU `/SYM64/` table (big-endian 64-bit count and offsets,
//!   then names, in member order) in place of both linker members, which
//!   `link.exe` rejects (LNK4003) and `lld-link` accepts. With more than
//!   65,535 members it writes only the first linker member.
//!
//! [`SizeLimit`] chooses between the first two; the `/SYM64/` and
//! first-member-only forms are not written (they are the GNU dialect's).

use alloc::borrow::Cow;
use alloc::collections::BTreeMap;
use alloc::vec;
use alloc::vec::Vec;
use core::fmt;

use crate::table_name::{EC_SYMBOLS, LONG_NAMES, SYMBOL_TABLE};
use crate::{
    Archive, ArchiveSymbol, Fields, HEADER_LEN, IndexSymbol, MAGIC, Member, MemberKind, digits,
    header,
};

/// The most members an index can number (its member numbers are 16-bit).
pub const MAX_MEMBERS: usize = 0xFFFF;

/// The longest name stored in the header itself (with its `/`, which
/// fills the name field).
pub const MAX_SHORT_NAME: usize = header::MAX_SHORT_NAME;

/// The mode `lib.exe` gives an object read from a writable file: a regular
/// file, readable and writable by all (`100666` in octal).
pub const MODE_WRITABLE: u32 = 0o100_666;

/// The mode `lib.exe` gives an object read from a read-only file
/// (`100444` in octal).
pub const MODE_READ_ONLY: u32 = 0o100_444;

/// The date `lib.exe /Brepro` writes: -1.
const BREPRO_DATE: &[u8] = b"-1";

/// The mode `llvm-lib` writes for every member, in octal.
const LLVM_LIB_MODE: &[u8] = b"644";

/// Which tool's header fields and table padding to write.
///
/// What each writes (`lib.exe` of MSVC 14.52, `llvm-lib` of LLVM 24):
///
/// | Member | `lib.exe` | `lib.exe /Brepro` | `llvm-lib` |
/// |---|---|---|---|
/// | linker members, `/<ECSYMBOLS>/` | now, blank, blank, `0` | `-1`, blank, blank, `0` | `0`, `0`, `0`, `0` |
/// | long names (`//`) | now, blank, blank, `0` | `-1`, blank, blank, `0` | all blank |
/// | an object | its file's time, blank, blank, `100666` (`100444` if read-only) | `-1`, blank, blank, `100666` | `0`, `0`, `0`, `644` |
/// | an import object (from `/DEF`) | now, blank, blank, `0` | `-1`, blank, blank, `0` | `0`, `0`, `0`, `644` |
///
/// "Now" is the time `lib.exe` ran, in seconds since 1970.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Style {
    /// `lib.exe` without `/Brepro`, run at `time`.
    LibExe {
        /// When it ran, in seconds since 1970.
        time: u64,
    },
    /// `lib.exe /Brepro`.
    LibExeBrepro,
    /// `llvm-lib` (always deterministic).
    LlvmLib,
}

impl Style {
    /// The fields of the linker members and `/<ECSYMBOLS>/`.
    pub fn table_fields(self) -> Fields {
        match self {
            Style::LibExe { time } => Fields::dated(time, 0),
            Style::LibExeBrepro => {
                Fields::new(BREPRO_DATE, b"", b"", b"0").unwrap_or(Fields::BLANK)
            }
            Style::LlvmLib => Fields::new(b"0", b"0", b"0", b"0").unwrap_or(Fields::BLANK),
        }
    }

    /// The fields of the long-names member.
    pub fn long_names_fields(self) -> Fields {
        match self {
            Style::LlvmLib => Fields::BLANK,
            _ => self.table_fields(),
        }
    }

    /// The fields of an object read from a file last written at `mtime`
    /// (seconds since 1970), read-only or not. (`lib.exe /Brepro`'s mode
    /// for a read-only file is likely `100444`, as without it: untested.)
    pub fn object_fields(self, mtime: u64, read_only: bool) -> Fields {
        let mode = if read_only {
            MODE_READ_ONLY
        } else {
            MODE_WRITABLE
        };
        match self {
            Style::LibExe { .. } => Fields::dated(mtime, mode),
            Style::LibExeBrepro => {
                let (mode, mode_len) = digits(u64::from(mode), 8);
                Fields::new(BREPRO_DATE, b"", b"", &mode[..mode_len]).unwrap_or(Fields::BLANK)
            }
            Style::LlvmLib => Fields::new(b"0", b"0", b"0", LLVM_LIB_MODE).unwrap_or(Fields::BLANK),
        }
    }

    /// The fields of an import object the tool made (from a `.def` file or
    /// `/EXPORT`), and of the import descriptor objects beside it.
    pub fn import_fields(self) -> Fields {
        match self {
            Style::LlvmLib => Fields::new(b"0", b"0", b"0", LLVM_LIB_MODE).unwrap_or(Fields::BLANK),
            _ => self.table_fields(),
        }
    }

    /// The tool's conventions for the tables and the padding.
    pub fn conventions(self) -> Conventions {
        Conventions {
            table_fields: self.table_fields(),
            long_names_fields: self.long_names_fields(),
            tables_padded_inside: self == Style::LlvmLib,
            padding: b'\n',
        }
    }
}

/// How a writer writes what isn't a member's own: the tables' header
/// fields, and the padding.
///
/// [`Style`] gives `lib.exe`'s and `llvm-lib`'s. Microsoft's own import
/// libraries in the Windows SDK (10.0.26100) show a third: every date
/// `4294967295` (-1 as an unsigned 32-bit number), and NUL for padding,
/// both after the tables and after odd-sized members (likely an older
/// `lib.exe` with `/Brepro`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Conventions {
    /// The fields of the linker members and `/<ECSYMBOLS>/`.
    pub table_fields: Fields,
    /// The fields of the long-names member.
    pub long_names_fields: Fields,
    /// Whether the tables' padding is inside their size (`llvm-lib`: NUL
    /// for the linker members and `/<ECSYMBOLS>/`, `\n` for the long
    /// names) rather than after it.
    pub tables_padded_inside: bool,
    /// The byte after an odd-sized member (and table, unless padded
    /// inside).
    pub padding: u8,
}

impl From<Style> for Conventions {
    fn from(style: Style) -> Self {
        style.conventions()
    }
}

/// How large an archive may be.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum SizeLimit {
    /// No larger than 0xFFFFFFFF bytes, as `lib.exe` (LNK1248) and so as
    /// `link.exe` reads.
    #[default]
    FourGiB,
    /// Any size, as long as every member's header offset fits in 32 bits,
    /// as `llvm-lib` writes. Only `lld-link` reads past 4 GiB.
    Offsets,
}

/// One member to write: its name, its header's fields, and its size.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MemberHeader<'a> {
    /// The name, as stored (`lib.exe` stores the path it was given, with
    /// `\` for `/`), without the trailing `/`.
    pub name: &'a [u8],
    /// The date, owner, group, and mode fields.
    pub fields: Fields,
    /// The data's size.
    pub size: u64,
}

/// A symbol a member defines, for the index.
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct MemberSymbol<'a> {
    /// Its name.
    pub name: Cow<'a, [u8]>,
    /// How the member defines it, which decides whether a later member
    /// takes the name's entry in `lib.exe`'s index ([`Definer::yields_to`]).
    pub definer: Definer,
}

impl<'a> MemberSymbol<'a> {
    /// A symbol the member defines (neither a common one nor an alias).
    pub fn defined(name: impl Into<Cow<'a, [u8]>>) -> Self {
        Self {
            name: name.into(),
            definer: Definer::Defined,
        }
    }
}

/// How a member defines a symbol the index lists for it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Definer {
    /// A definition: in a section (a COMDAT's too) or absolute, external
    /// or weak.
    Defined,
    /// A common symbol (external and undefined, with its size as its
    /// value), or a weak external with a value, which `lib.exe` lists and
    /// treats as one.
    Common,
    /// A weak external whose search is `IMAGE_WEAK_EXTERN_SEARCH_ALIAS`,
    /// undefined (as clang-cl writes `??_E` vector deleting destructors,
    /// aliases of `??_G`, and turbonop-lib a moved name in the member that gave
    /// it up).
    Alias,
}

impl Definer {
    /// Whether, in `tool`'s index, a name whose entry names a member that
    /// defines it as `self` goes to a later member that defines it as
    /// `later` (see [`Tool`]): with `lib.exe`, an alias yields to any later
    /// definer, and a common one to a later definition or common one (not
    /// to an alias); `llvm-lib` keeps the first.
    pub fn yields_to(self, later: Definer, tool: Tool) -> bool {
        tool == Tool::LibExe
            && match self {
                Definer::Defined => false,
                Definer::Common => later != Definer::Alias,
                Definer::Alias => true,
            }
    }
}

/// The symbols a member defines, for the index (see [`symbols`]
/// for the ones `lib.exe` and `llvm-lib` list).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct MemberSymbols<'a> {
    /// The symbols the linker members list, in the member's own order (its
    /// symbol table's).
    pub symbols: Vec<MemberSymbol<'a>>,
    /// The symbols `/<ECSYMBOLS>/` lists.
    pub ec_symbols: Vec<MemberSymbol<'a>>,
}

/// Whose way of building the index to follow.
///
/// | | `lib.exe` | `llvm-lib` |
/// |---|---|---|
/// | each member's symbols in the first linker member | sorted by name | in its symbol table's order |
/// | a name more than one member defines | the first member's, but that an alias yields to any later member's, and a common symbol to a later member's definition or common one (so of aliases only, the last; of commons only, the last) | the first member's |
///
/// (Measured with MSVC 14.52 and LLVM 24 on objects defining, holding as
/// common, and holding as an alias the same names in different orders: a
/// common of 8 bytes then one of 16, 16 then 8, a common before a
/// definition and after one; an alias in two and three members, with
/// members between; an alias before and after a definition, a COMDAT one,
/// and a common one, and between two; aliases whose member also has a
/// plain undefined record of the name, as turbonop-lib's givers do; weak
/// externals in a section and absolute, which count as definitions, and
/// with a value, which counts as a common symbol. x64, x86, and
/// ARM64, and in an ARM64X archive, the linker members' and
/// `/<ECSYMBOLS>/`'s each by the same rule. `tools/turbonop-lib/aliases`.
/// lib.exe refuses aliases of one name with different defaults, LNK1227;
/// llvm-lib takes them.)
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Tool {
    /// `lib.exe`.
    LibExe,
    /// `llvm-lib`.
    LlvmLib,
}

/// What the archive's index holds: the first linker member's symbols in
/// its order (the second linker member is the same symbols sorted), and
/// `/<ECSYMBOLS>/`'s, if the archive has one.
///
/// The second linker member lists the members, and its symbols (and
/// `/<ECSYMBOLS>/`'s) name them by their place in that list. The list is
/// in archive order, but for an import library from `lib /DEF`, which
/// lists them in the `.def` file's order (as its first linker member
/// does), while the archive holds them sorted by name.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Index<'a> {
    /// The first linker member's symbols, in its order.
    pub symbols: Vec<IndexSymbol<'a>>,
    /// `/<ECSYMBOLS>/`'s symbols (in any order: they are written sorted),
    /// or `None` for an archive without one.
    pub ec_symbols: Option<Vec<IndexSymbol<'a>>>,
    /// The second linker member's list of members, by their positions in
    /// the archive, if not every member in archive order. A `None` entry
    /// is listed with offset 0, as in some of Microsoft's import libraries
    /// (`link.exe`'s, likely for exports given no member).
    pub member_list: Option<Vec<Option<u32>>>,
}

/// Sorts positions by a total order (a [`Layout::new_sorting`] caller's
/// sort, which may split the work across threads: any sort gives the same
/// result, as no two positions compare equal).
pub type Sorter<'s> =
    &'s dyn Fn(&mut Vec<u32>, &(dyn Fn(&u32, &u32) -> core::cmp::Ordering + Sync));

/// The positions of `names` sorted by name, ties in their order.
fn sorted_order<'n>(names: impl Iterator<Item = &'n [u8]>, sort: Sorter<'_>) -> Vec<u32> {
    let names: Vec<&[u8]> = names.collect();
    // (Positions are below 2^32: a symbol table's count is 32-bit.)
    let mut order: Vec<u32> = (0..u32::try_from(names.len()).unwrap_or(u32::MAX)).collect();
    sort(&mut order, &|&a, &b| {
        names[a as usize]
            .cmp(names[b as usize])
            .then_with(|| a.cmp(&b))
    });
    order
}

/// [`sorted_order`]'s sort on one thread. (A `Vec`, as a [`Sorter`]
/// takes: a parallel sort splits and merges it.)
#[allow(clippy::ptr_arg)]
fn sort_here(v: &mut Vec<u32>, cmp: &(dyn Fn(&u32, &u32) -> core::cmp::Ordering + Sync)) {
    v.sort_unstable_by(cmp);
}

/// [`name_hash`]'s starting state (before the name's length is mixed in):
/// 2^64 divided by the golden ratio.
const NAME_HASH_START: u64 = 0x9E37_79B9_7F4A_7C15;

/// What [`name_hash`] multiplies each word of a name by: an odd constant
/// of well-mixed bits.
const NAME_HASH_MULTIPLIER: u128 = 0xD6E8_FEB8_6659_FD93;

/// A hash of a symbol's name, for [`one_of_each`]'s table: eight bytes at a
/// time, multiplied and folded.
#[allow(clippy::cast_possible_truncation)] // the fold keeps each half
fn name_hash(name: &[u8]) -> u64 {
    let mut hash: u64 = NAME_HASH_START ^ name.len() as u64;
    let (words, rest) = name.as_chunks::<8>();
    for word in words {
        let product = u128::from(hash ^ u64::from_le_bytes(*word)) * NAME_HASH_MULTIPLIER;
        hash = (product as u64) ^ ((product >> 64) as u64);
    }
    let mut last = [0u8; 8];
    last[..rest.len()].copy_from_slice(rest);
    let product = u128::from(hash ^ u64::from_le_bytes(last)) * NAME_HASH_MULTIPLIER;
    (product as u64) ^ ((product >> 64) as u64)
}

/// `symbols` (each with its member) with each name once: the first's, or
/// with `lib.exe`, the first not superseded ([`Definer::yields_to`]).
#[allow(clippy::cast_possible_truncation)] // a hash's low bits; positions below 2^32
fn one_of_each<'a>(symbols: Vec<(MemberSymbol<'a>, u32)>, tool: Tool) -> Vec<IndexSymbol<'a>> {
    // Each name's winner so far, in an open-addressed table of positions
    // (in order, so the first definition is met first): one pass, rather
    // than a sort by name.
    let mut keep = vec![false; symbols.len()];
    let capacity = (symbols.len() * 2).next_power_of_two().max(16);
    let mask = capacity - 1;
    let mut slots: Vec<u32> = vec![u32::MAX; capacity];
    for (i, (s, _)) in symbols.iter().enumerate() {
        let mut at = name_hash(&s.name) as usize & mask;
        loop {
            let winner = slots[at];
            if winner == u32::MAX {
                // (Positions fit: a symbol table's count is 32-bit.)
                slots[at] = i as u32;
                keep[i] = true;
                break;
            }
            let winner = winner as usize;
            if symbols[winner].0.name == s.name {
                if symbols[winner].0.definer.yields_to(s.definer, tool) {
                    keep[winner] = false;
                    keep[i] = true;
                    slots[at] = i as u32;
                }
                break;
            }
            at = (at + 1) & mask;
        }
    }
    symbols
        .into_iter()
        .zip(keep)
        .filter_map(|((s, member), k)| {
            k.then_some(IndexSymbol {
                name: s.name,
                member,
            })
        })
        .collect()
}

impl<'a> Index<'a> {
    /// The index of every member, given in the first linker member's order
    /// (archive order, but for `lib /DEF`'s import libraries), each with
    /// its position in the archive and its symbols, built as `tool` builds
    /// it. The members' order is also the second linker member's list of
    /// them. `ec` gives the archive a `/<ECSYMBOLS>/` (ARM64EC and ARM64X
    /// archives).
    pub fn build(
        members: impl IntoIterator<Item = (u32, MemberSymbols<'a>)>,
        tool: Tool,
        ec: bool,
    ) -> Self {
        let mut symbols = Vec::new();
        let mut ec_symbols = Vec::new();
        let mut list = Vec::new();
        for (member, mut s) in members {
            list.push(member);
            if tool == Tool::LibExe {
                s.symbols.sort_by(|a, b| a.name.cmp(&b.name));
            }
            symbols.extend(s.symbols.into_iter().map(|s| (s, member)));
            ec_symbols.extend(s.ec_symbols.into_iter().map(|s| (s, member)));
        }
        let in_order = list.iter().enumerate().all(|(i, &m)| m as usize == i);
        Self {
            symbols: one_of_each(symbols, tool),
            ec_symbols: ec.then(|| one_of_each(ec_symbols, tool)),
            member_list: (!in_order).then(|| list.into_iter().map(Some).collect()),
        }
    }
}

/// Why an archive can't be written.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum WriteError {
    /// The archive would be larger than 0xFFFFFFFF bytes (`lib.exe`'s
    /// LNK1248), with [`SizeLimit::FourGiB`].
    TooLarge {
        /// Its size.
        size: u64,
    },
    /// A member's header would be at an offset that doesn't fit in 32
    /// bits.
    OffsetTooLarge {
        /// The member's position.
        member: usize,
        /// Its header's offset.
        offset: u64,
    },
    /// More than [`MAX_MEMBERS`] members (`lib.exe`'s LNK1189).
    TooManyMembers {
        /// How many.
        count: usize,
    },
    /// A member's size doesn't fit its header's ten digits.
    MemberTooLarge {
        /// The member's position.
        member: usize,
    },
    /// A member's name is empty (it would be `/`, a linker member's), or,
    /// long, holds a NUL or a newline, which end it, or ends with a `/`,
    /// which readers take for GNU's terminator.
    BadName {
        /// The member's position.
        member: usize,
    },
    /// A symbol's name holds a NUL, which ends it in the index.
    BadSymbol {
        /// Its position in the index's list.
        symbol: usize,
    },
    /// A symbol names a member that isn't there, or isn't in the member
    /// list.
    NoSuchMember {
        /// Its position in the index's list (the EC symbols after the
        /// others).
        symbol: usize,
    },
    /// The member list names a member that isn't there.
    NoSuchListedMember {
        /// Its position in the list.
        position: usize,
    },
}

impl fmt::Display for WriteError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            WriteError::TooLarge { size } => write!(
                f,
                "the archive would be {size:#X} bytes, larger than 0xFFFFFFFF"
            ),
            WriteError::OffsetTooLarge { member, offset } => write!(
                f,
                "member {member} would be at offset {offset:#X}, past 32 bits"
            ),
            WriteError::TooManyMembers { count } => {
                write!(f, "{count} members, more than {MAX_MEMBERS}")
            }
            WriteError::MemberTooLarge { member } => {
                write!(f, "member {member} is too large for its header")
            }
            WriteError::BadName { member } => {
                write!(
                    f,
                    "member {member}'s name is empty or holds a NUL or newline"
                )
            }
            WriteError::BadSymbol { symbol } => write!(f, "symbol {symbol}'s name holds a NUL"),
            WriteError::NoSuchMember { symbol } => {
                write!(f, "symbol {symbol} names a member that isn't there")
            }
            WriteError::NoSuchListedMember { position } => {
                write!(f, "member list entry {position} isn't a member")
            }
        }
    }
}

impl core::error::Error for WriteError {}

/// A count, for a table (whose counts are 32-bit).
fn u32_len(n: usize) -> u32 {
    u32::try_from(n).unwrap_or(u32::MAX)
}

/// A member's name field: its name, or its offset in the long names.
#[derive(Clone, Copy, Debug)]
enum NameField {
    Short,
    Long(u32),
}

/// Where everything in an archive goes, worked out before any of it is
/// written: the bytes before the first member (the signature and the
/// tables), and each member's header and offset.
///
/// The members can then be written in any order, or in parallel, into
/// their own parts of the output ([`Layout::split_mut`]), or their data
/// copied in even pieces ([`Layout::prepare_mut`]: 4.6 to 5.1 GiB/s on 8
/// threads, into memory, for LLVM's four largest libraries, 5.4 GiB, read
/// from the page cache).
#[derive(Clone, Debug)]
pub struct Layout<'a> {
    head: Vec<u8>,
    members: Vec<(MemberHeader<'a>, NameField, u64)>,
    size: u64,
    padding: u8,
}

/// A table's size with its padding inside (`llvm-lib`) or not.
fn padded(len: usize, inside: bool) -> usize {
    if inside { len + (len & 1) } else { len }
}

/// A member header: `name` (as stored, cut to its field), `fields`, and
/// `size` (cut to its field's ten digits).
fn header(name: &[u8], fields: &Fields, size: u64) -> [u8; HEADER_LEN] {
    let mut h = [b' '; HEADER_LEN];
    let name = &name[..name.len().min(header::len(header::NAME))];
    h[header::NAME.start..][..name.len()].copy_from_slice(name);
    h[header::DATE].copy_from_slice(&fields.date);
    h[header::UID].copy_from_slice(&fields.uid);
    h[header::GID].copy_from_slice(&fields.gid);
    h[header::MODE].copy_from_slice(&fields.mode);
    let (size, len) = digits(size, 10);
    let len = len.min(header::len(header::SIZE));
    h[header::SIZE.start..][..len].copy_from_slice(&size[..len]);
    h[header::TERMINATOR].copy_from_slice(header::TERMINATOR_TEXT);
    h
}

/// How a table of odd size is padded.
#[derive(Clone, Copy)]
enum Padding {
    /// With this byte, inside its size.
    Inside(u8),
    /// With this byte, after it.
    After(u8),
}

/// Appends a table member: its header, `body`, and its padding.
fn push_table(out: &mut Vec<u8>, name: &[u8], fields: &Fields, body: &[u8], pad: Padding) {
    push_table_with(out, name, fields, body.len(), pad, |out| {
        out.extend_from_slice(body);
    });
}

/// Appends a table member of `len` bytes, which `fill` appends after its
/// header (straight into `out`: an archive index is tens of megabytes,
/// and a body made apart would be a second copy of it), and its padding.
fn push_table_with(
    out: &mut Vec<u8>,
    name: &[u8],
    fields: &Fields,
    len: usize,
    pad: Padding,
    fill: impl FnOnce(&mut Vec<u8>),
) {
    let odd = len % 2 == 1;
    let size = len + usize::from(odd && matches!(pad, Padding::Inside(_)));
    out.extend_from_slice(&header(name, fields, size as u64));
    let start = out.len();
    fill(out);
    debug_assert_eq!(out.len() - start, len);
    if odd {
        out.push(match pad {
            Padding::Inside(b) | Padding::After(b) => b,
        });
    }
}

impl<'a> Layout<'a> {
    /// Lays out an archive of `members`, in this order, with `index`.
    pub fn new(
        members: &[MemberHeader<'a>],
        index: &Index<'_>,
        conventions: impl Into<Conventions>,
        limit: SizeLimit,
    ) -> Result<Self, WriteError> {
        Self::new_sorting(members, index, conventions, limit, &sort_here)
    }

    /// [`Layout::new`], the index's names sorted (for the second linker
    /// member and `/<ECSYMBOLS>/`) by `sort`: a caller with threads can
    /// split the sort across them. The layout is the same.
    pub fn new_sorting(
        members: &[MemberHeader<'a>],
        index: &Index<'_>,
        conventions: impl Into<Conventions>,
        limit: SizeLimit,
        sort: Sorter<'_>,
    ) -> Result<Self, WriteError> {
        let conventions = conventions.into();
        if members.len() > MAX_MEMBERS {
            return Err(WriteError::TooManyMembers {
                count: members.len(),
            });
        }
        let inside = conventions.tables_padded_inside;
        let check = |symbols: &[IndexSymbol<'_>], base: usize| -> Result<usize, WriteError> {
            let mut names = 0usize;
            for (i, s) in symbols.iter().enumerate() {
                if s.member as usize >= members.len() {
                    return Err(WriteError::NoSuchMember { symbol: base + i });
                }
                if s.name.contains(&0) {
                    return Err(WriteError::BadSymbol { symbol: base + i });
                }
                names += s.name.len() + 1;
            }
            Ok(names)
        };
        let list: Vec<Option<u32>> = match &index.member_list {
            Some(list) => {
                if let Some(i) = list
                    .iter()
                    .position(|m| m.is_some_and(|m| m as usize >= members.len()))
                {
                    return Err(WriteError::NoSuchListedMember { position: i });
                }
                if list.len() > MAX_MEMBERS {
                    return Err(WriteError::TooManyMembers { count: list.len() });
                }
                list.clone()
            }
            None => (0..u32_len(members.len())).map(Some).collect(),
        };
        // Each member's number in the list (from 1; 0 if unlisted).
        let mut numbers = vec![0u16; members.len()];
        for (i, m) in list.iter().enumerate().rev() {
            if let Some(m) = m {
                // (At most 65,535 entries.)
                numbers[*m as usize] = u16::try_from(i + 1).unwrap_or(u16::MAX);
            }
        }
        let names = check(&index.symbols, 0)?;
        let ec_names = match &index.ec_symbols {
            Some(ec) => Some(check(ec, index.symbols.len())?),
            None => None,
        };
        let unlisted = |symbols: &[IndexSymbol<'_>], base: usize| {
            symbols
                .iter()
                .position(|s| numbers[s.member as usize] == 0)
                .map(|i| WriteError::NoSuchMember { symbol: base + i })
        };
        if let Some(e) = unlisted(&index.symbols, 0) {
            return Err(e);
        }
        if let Some(e) = index
            .ec_symbols
            .as_ref()
            .and_then(|ec| unlisted(ec, index.symbols.len()))
        {
            return Err(e);
        }

        // Long names: each distinct one once, in member order.
        let mut long_names: Vec<u8> = Vec::new();
        let mut seen: BTreeMap<&[u8], u32> = BTreeMap::new();
        let mut fields = Vec::with_capacity(members.len());
        for (i, m) in members.iter().enumerate() {
            if m.size > header::MAX_SIZE {
                return Err(WriteError::MemberTooLarge { member: i });
            }
            // (An empty name would be `/`, the linker members'.)
            if m.name.is_empty() {
                return Err(WriteError::BadName { member: i });
            }
            if m.name.len() <= MAX_SHORT_NAME && !m.name.contains(&b'/') {
                fields.push(NameField::Short);
                continue;
            }
            // (Readers end a long name at a NUL, or at GNU's `\n`, and take
            // a `/` that ends it for GNU's terminator.)
            if m.name.contains(&0) || m.name.contains(&b'\n') || m.name.ends_with(b"/") {
                return Err(WriteError::BadName { member: i });
            }
            let at = *seen.entry(m.name).or_insert_with(|| {
                let at = long_names.len();
                long_names.extend_from_slice(m.name);
                long_names.push(0);
                // (Below 65,535 names of at most a member's size each.)
                u32::try_from(at).unwrap_or(u32::MAX)
            });
            fields.push(NameField::Long(at));
        }

        let symbol_count = index.symbols.len();
        let first_len = 4 + 4 * symbol_count + names;
        let second_len = 4 + 4 * list.len() + 4 + 2 * symbol_count + names;
        let table = |len: usize| HEADER_LEN + padded(len, inside) + (padded(len, inside) & 1);
        let mut head_len = MAGIC.len() + table(first_len) + table(second_len);
        if !long_names.is_empty() {
            head_len += table(long_names.len());
        }
        let ec_len = index
            .ec_symbols
            .as_ref()
            .zip(ec_names)
            .map(|(ec, names)| 4 + 2 * ec.len() + names);
        if let Some(len) = ec_len {
            head_len += table(len);
        }

        // Each member's header offset.
        let mut at = head_len as u64;
        let mut laid = Vec::with_capacity(members.len());
        for (i, (m, f)) in members.iter().zip(fields).enumerate() {
            if limit == SizeLimit::Offsets && at > u64::from(u32::MAX) {
                return Err(WriteError::OffsetTooLarge {
                    member: i,
                    offset: at,
                });
            }
            laid.push((*m, f, at));
            at += HEADER_LEN as u64 + m.size + (m.size & 1);
        }
        if limit == SizeLimit::FourGiB && at > u64::from(u32::MAX) {
            return Err(WriteError::TooLarge { size: at });
        }
        // (Every offset now fits in 32 bits.)
        let offset = |member: u32| u32::try_from(laid[member as usize].2).unwrap_or(u32::MAX);

        let mut head = Vec::with_capacity(head_len);
        head.extend_from_slice(MAGIC);
        let fields = conventions.table_fields;
        let pad = if inside {
            Padding::Inside(0)
        } else {
            Padding::After(conventions.padding)
        };
        // The first linker member.
        push_table_with(&mut head, SYMBOL_TABLE, &fields, first_len, pad, |body| {
            body.extend_from_slice(&u32_len(symbol_count).to_be_bytes());
            for s in &index.symbols {
                body.extend_from_slice(&offset(s.member).to_be_bytes());
            }
            for s in &index.symbols {
                body.extend_from_slice(&s.name);
                body.push(0);
            }
        });
        // The second, sorted.
        let order = sorted_order(index.symbols.iter().map(|s| &*s.name), sort);
        push_table_with(&mut head, SYMBOL_TABLE, &fields, second_len, pad, |body| {
            body.extend_from_slice(&u32_len(list.len()).to_le_bytes());
            for m in &list {
                body.extend_from_slice(&m.map_or(0, offset).to_le_bytes());
            }
            body.extend_from_slice(&u32_len(symbol_count).to_le_bytes());
            for &i in &order {
                let number = numbers[index.symbols[i as usize].member as usize];
                body.extend_from_slice(&number.to_le_bytes());
            }
            for &i in &order {
                body.extend_from_slice(&index.symbols[i as usize].name);
                body.push(0);
            }
        });
        drop(order);
        if !long_names.is_empty() {
            let pad = if inside { Padding::Inside(b'\n') } else { pad };
            push_table(
                &mut head,
                LONG_NAMES,
                &conventions.long_names_fields,
                &long_names,
                pad,
            );
        }
        if let (Some(ec), Some(ec_len)) = (&index.ec_symbols, ec_len) {
            let order = sorted_order(ec.iter().map(|s| &*s.name), sort);
            push_table_with(&mut head, EC_SYMBOLS, &fields, ec_len, pad, |body| {
                body.extend_from_slice(&u32_len(ec.len()).to_le_bytes());
                for &i in &order {
                    let number = numbers[ec[i as usize].member as usize];
                    body.extend_from_slice(&number.to_le_bytes());
                }
                for &i in &order {
                    body.extend_from_slice(&ec[i as usize].name);
                    body.push(0);
                }
            });
        }
        debug_assert_eq!(head.len(), head_len);
        Ok(Self {
            head,
            members: laid,
            size: at,
            padding: conventions.padding,
        })
    }

    /// The archive's size.
    pub fn size(&self) -> u64 {
        self.size
    }

    /// The bytes before the first member: the signature and the tables.
    pub fn head(&self) -> &[u8] {
        &self.head
    }

    /// How many members there are.
    pub fn len(&self) -> usize {
        self.members.len()
    }

    /// Whether there are none.
    pub fn is_empty(&self) -> bool {
        self.members.is_empty()
    }

    /// The offset of member `i`'s header.
    pub fn offset(&self, i: usize) -> u64 {
        self.members[i].2
    }

    /// The bytes member `i` takes: its header, its data, and its padding.
    pub fn span(&self, i: usize) -> u64 {
        let size = self.members[i].0.size;
        HEADER_LEN as u64 + size + (size & 1)
    }

    /// Member `i`'s header.
    pub fn header(&self, i: usize) -> [u8; HEADER_LEN] {
        let (m, f, _) = &self.members[i];
        match f {
            NameField::Short => {
                let mut name = [b' '; header::len(header::NAME)];
                name[..m.name.len()].copy_from_slice(m.name);
                name[m.name.len()] = b'/';
                header(&name, &m.fields, m.size)
            }
            NameField::Long(at) => {
                let (offset, offset_len) = digits(u64::from(*at), 10);
                let mut name = [b' '; header::len(header::NAME)];
                name[0] = b'/';
                name[1..=offset_len].copy_from_slice(&offset[..offset_len]);
                header(&name, &m.fields, m.size)
            }
        }
    }

    /// Writes member `i` (`data`, of the size it was laid out with) into
    /// `out`, which is its [`span`](Self::span) long.
    ///
    /// # Panics
    ///
    /// If `data` or `out` is not the size laid out.
    pub fn write_member(&self, i: usize, data: &[u8], out: &mut [u8]) {
        let size = self.members[i].0.size;
        assert_eq!(data.len() as u64, size, "member {i}'s data");
        assert_eq!(out.len() as u64, self.span(i), "member {i}'s span");
        out[..HEADER_LEN].copy_from_slice(&self.header(i));
        out[HEADER_LEN..HEADER_LEN + data.len()].copy_from_slice(data);
        if size & 1 == 1 {
            out[HEADER_LEN + data.len()] = self.padding;
        }
    }

    /// Splits an output of the archive's [`size`](Self::size) into the head
    /// and each member's span, to write separately (or in parallel).
    ///
    /// # Panics
    ///
    /// If `out` is not the archive's size.
    pub fn split_mut<'o>(&self, out: &'o mut [u8]) -> (&'o mut [u8], Vec<&'o mut [u8]>) {
        assert_eq!(out.len() as u64, self.size, "the archive's size");
        let (head, mut rest) = out.split_at_mut(self.head.len());
        let mut spans = Vec::with_capacity(self.members.len());
        for i in 0..self.members.len() {
            // (Every span fits: the whole archive does.)
            let (span, after) = rest.split_at_mut(usize::try_from(self.span(i)).unwrap_or(0));
            spans.push(span);
            rest = after;
        }
        (head, spans)
    }

    /// Writes into `out` (of the archive's [`size`](Self::size)) all but
    /// the members' data: the head, each header, and each padding byte.
    /// Returns the copies left to make, each a part of `out` and the data
    /// that goes there, of at most `piece` bytes (each member's data, from
    /// `data(i)`, cut into pieces), for the caller to make in any order or
    /// on any number of threads: even shares however uneven the members.
    ///
    /// # Panics
    ///
    /// If `out` is not the archive's size, or `data(i)` not member `i`'s,
    /// or `piece` is 0.
    pub fn prepare_mut<'o, 'd>(
        &self,
        out: &'o mut [u8],
        mut data: impl FnMut(usize) -> &'d [u8],
        piece: usize,
    ) -> Vec<(&'o mut [u8], &'d [u8])> {
        let (head, spans) = self.split_mut(out);
        head.copy_from_slice(&self.head);
        let mut copies = Vec::new();
        for (i, span) in spans.into_iter().enumerate() {
            let d = data(i);
            assert_eq!(d.len() as u64, self.members[i].0.size, "member {i}'s data");
            let (header, rest) = span.split_at_mut(HEADER_LEN);
            header.copy_from_slice(&self.header(i));
            let (body, pad) = rest.split_at_mut(d.len());
            pad.fill(self.padding);
            copies.extend(body.chunks_mut(piece).zip(d.chunks(piece)));
        }
        copies
    }

    /// Writes the whole archive into `out` (of its [`size`](Self::size)),
    /// with `data(i)` giving member `i`'s data.
    pub fn write_into<'d>(&self, out: &mut [u8], mut data: impl FnMut(usize) -> &'d [u8]) {
        let (head, spans) = self.split_mut(out);
        head.copy_from_slice(&self.head);
        for (i, span) in spans.into_iter().enumerate() {
            self.write_member(i, data(i), span);
        }
    }
}

/// A Microsoft archive read back into what [`write()`] takes: its members
/// (with their header fields), its index, and its conventions. Writing
/// them again gives the archive back, byte for byte (as for every library
/// of the corpora tried: see the `roundtrip` example).
#[derive(Clone, Debug)]
pub struct Contents<'a> {
    /// The members, in archive order.
    pub members: Vec<NewMember<'a>>,
    /// The index, as the tables hold it.
    pub index: Index<'a>,
    /// The tables' header fields and the padding.
    pub conventions: Conventions,
    /// The tool whose tables these look like, if one's.
    pub style: Option<Style>,
}

/// Why an archive can't be read back for writing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReadError {
    /// A thin archive, or one without both linker members (GNU, BSD).
    NotMicrosoft,
    /// A table after the first file.
    TableAmongFiles {
        /// Its header's offset.
        offset: u64,
    },
    /// A table that doesn't parse, or names a member that isn't there.
    BadTable(&'static str),
    /// A member whose header fields don't fit [`Fields`] (or whose name
    /// isn't stored in the archive).
    BadMember {
        /// Its header's offset.
        offset: u64,
    },
}

impl fmt::Display for ReadError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ReadError::NotMicrosoft => f.write_str("not a Microsoft archive"),
            ReadError::TableAmongFiles { offset } => {
                write!(f, "a table among the files, at {offset:#x}")
            }
            ReadError::BadTable(what) => write!(f, "{what} unreadable"),
            ReadError::BadMember { offset } => write!(f, "member at {offset:#x} unreadable"),
        }
    }
}

impl core::error::Error for ReadError {}

/// The size of the first linker member's contents, without padding.
fn first_member_len(data: &[u8]) -> Option<usize> {
    let count = usize::try_from(u32::from_be_bytes(data.get(..4)?.try_into().ok()?)).ok()?;
    names_end(data, 4usize.checked_add(count.checked_mul(4)?)?, count)
}

/// The position after `count` NUL-terminated names from `at`.
fn names_end(data: &[u8], mut at: usize, count: usize) -> Option<usize> {
    for _ in 0..count {
        at += turbonop_core::find_nul(data.get(at..)?)? + 1;
    }
    Some(at)
}

/// The size of the second linker member's contents, without padding.
fn second_member_len(data: &[u8]) -> Option<usize> {
    let u32_at =
        |at: usize| -> Option<usize> { usize::try_from(turbonop_core::u32_le_at(data, at)?).ok() };
    let member_count = u32_at(0)?;
    let at = 4usize.checked_add(member_count.checked_mul(4)?)?;
    let count = u32_at(at)?;
    names_end(
        data,
        at.checked_add(4)?.checked_add(count.checked_mul(2)?)?,
        count,
    )
}

/// The size of `/<ECSYMBOLS>/`'s contents, without padding.
fn ec_member_len(data: &[u8]) -> Option<usize> {
    let count = usize::try_from(u32::from_le_bytes(data.get(..4)?.try_into().ok()?)).ok()?;
    names_end(data, 4usize.checked_add(count.checked_mul(2)?)?, count)
}

impl<'a> Contents<'a> {
    /// Reads `archive` back.
    pub fn read(archive: &Archive<'a>) -> Result<Self, ReadError> {
        if archive.is_thin() {
            return Err(ReadError::NotMicrosoft);
        }
        let all: Vec<Member<'a>> = archive.members().collect();
        let tables = all
            .iter()
            .take_while(|m| m.kind != MemberKind::File)
            .count();
        let (tables, files) = all.split_at(tables);
        if let Some(m) = files.iter().find(|m| m.kind != MemberKind::File) {
            return Err(ReadError::TableAmongFiles {
                offset: m.header_offset,
            });
        }
        let linker: Vec<&Member<'a>> = tables.iter().filter(|m| &*m.name == SYMBOL_TABLE).collect();
        let [first, _second] = linker[..] else {
            return Err(ReadError::NotMicrosoft);
        };

        // The conventions, from the tables themselves.
        let table_fields = Fields::of(first).ok_or(ReadError::BadTable("a linker member"))?;
        let style = match (first.date, first.uid) {
            (BREPRO_DATE, b"") => Some(Style::LibExeBrepro),
            (b"0", b"0") => Some(Style::LlvmLib),
            (date, b"") if !date.is_empty() && date.iter().all(u8::is_ascii_digit) => {
                core::str::from_utf8(date)
                    .ok()
                    .and_then(|d| d.parse().ok())
                    .map(|time| Style::LibExe { time })
            }
            _ => None,
        };
        // Padded inside if a table's contents are shorter than its size.
        // (If none is of odd size, either way writes the same bytes.)
        let inside = tables.iter().any(|t| {
            let natural = match t.kind {
                MemberKind::SymbolTable if core::ptr::eq(t, first) => first_member_len(t.data),
                MemberKind::SymbolTable => second_member_len(t.data),
                MemberKind::EcSymbolTable => ec_member_len(t.data),
                _ => t
                    .data
                    .ends_with(b"\0\n")
                    .then(|| t.data.len() - 1)
                    .or(Some(t.data.len())),
            };
            natural.is_some_and(|n| n < t.data.len())
        });
        let mut conventions = Conventions {
            table_fields,
            long_names_fields: table_fields,
            tables_padded_inside: inside,
            padding: b'\n',
        };
        if let Some(names) = tables.iter().find(|m| m.kind == MemberKind::LongNames) {
            conventions.long_names_fields =
                Fields::of(names).ok_or(ReadError::BadTable("the long names"))?;
        } else if let Some(style) = style {
            conventions.long_names_fields = style.long_names_fields();
        }
        let padded_after = |m: &&Member<'_>| {
            m.data.len() % 2 == 1
                && !(conventions.tables_padded_inside && m.kind != MemberKind::File)
        };
        let data = archive.data();
        if let Some(m) = all.iter().find(padded_after)
            && let Some(&b) = usize::try_from(m.data_offset)
                .ok()
                .and_then(|at| data.get(at + m.data.len()))
        {
            conventions.padding = b;
        }

        // The index, by member positions (the files' offsets ascend).
        let offsets: Vec<u64> = files.iter().map(|m| m.header_offset).collect();
        let number = |offset: u64| -> Option<u32> {
            offsets
                .binary_search(&offset)
                .ok()
                .and_then(|i| u32::try_from(i).ok())
        };
        let to_index = |symbols: Vec<ArchiveSymbol<'a>>, what| {
            symbols
                .into_iter()
                .map(|s| {
                    Some(IndexSymbol {
                        name: Cow::Borrowed(s.name),
                        member: number(s.member)?,
                    })
                })
                .collect::<Option<Vec<_>>>()
                .ok_or(ReadError::BadTable(what))
        };
        let first_symbols = archive
            .first_linker_member()
            .ok_or(ReadError::BadTable("the first linker member"))?;
        let symbols = to_index(first_symbols, "the first linker member")?;
        let ec_symbols = match archive.ec_symbols() {
            Some(ec) => Some(to_index(ec, "/<ECSYMBOLS>/")?),
            None if tables.iter().any(|m| m.kind == MemberKind::EcSymbolTable) => {
                return Err(ReadError::BadTable("/<ECSYMBOLS>/"));
            }
            None => None,
        };
        let (list, _) = archive
            .second_linker_member()
            .ok_or(ReadError::BadTable("the second linker member"))?;
        // (Offset 0 is a hole in the list.)
        let list = list
            .iter()
            .map(|&o| {
                if o == 0 {
                    Some(None)
                } else {
                    number(o).map(Some)
                }
            })
            .collect::<Option<Vec<Option<u32>>>>()
            .ok_or(ReadError::BadTable("the second linker member"))?;
        let in_order = list.len() == files.len()
            && list
                .iter()
                .enumerate()
                .all(|(i, &m)| m.is_some_and(|m| m as usize == i));
        let index = Index {
            symbols,
            ec_symbols,
            member_list: (!in_order).then_some(list),
        };

        let mut members = Vec::with_capacity(files.len());
        for m in files {
            let bad = ReadError::BadMember {
                offset: m.header_offset,
            };
            let Cow::Borrowed(name) = m.name else {
                return Err(bad);
            };
            members.push(NewMember {
                name,
                fields: Fields::of(m).ok_or(bad)?,
                data: m.data,
            });
        }
        Ok(Self {
            members,
            index,
            conventions,
            style,
        })
    }

    /// The archive's layout, to write it again.
    pub fn layout(&self, limit: SizeLimit) -> Result<Layout<'a>, WriteError> {
        let headers: Vec<MemberHeader<'a>> = self
            .members
            .iter()
            .map(|m| MemberHeader {
                name: m.name,
                fields: m.fields,
                size: m.data.len() as u64,
            })
            .collect();
        Layout::new(&headers, &self.index, self.conventions, limit)
    }

    /// The archive, written again.
    pub fn write(&self, limit: SizeLimit) -> Result<Vec<u8>, WriteError> {
        write(&self.members, &self.index, self.conventions, limit)
    }
}

/// One member to write, with its data.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NewMember<'a> {
    /// The name, as stored, without the trailing `/`.
    pub name: &'a [u8],
    /// The date, owner, group, and mode fields.
    pub fields: Fields,
    /// The member's data.
    pub data: &'a [u8],
}

/// Writes an archive of `members`, in this order, with `index`.
pub fn write(
    members: &[NewMember<'_>],
    index: &Index<'_>,
    conventions: impl Into<Conventions>,
    limit: SizeLimit,
) -> Result<Vec<u8>, WriteError> {
    let headers: Vec<MemberHeader<'_>> = members
        .iter()
        .map(|m| MemberHeader {
            name: m.name,
            fields: m.fields,
            size: m.data.len() as u64,
        })
        .collect();
    let layout = Layout::new(&headers, index, conventions, limit)?;
    let size = usize::try_from(layout.size()).map_err(|_| WriteError::TooLarge {
        size: layout.size(),
    })?;
    let mut out = vec![0u8; size];
    layout.write_into(&mut out, |i| members[i].data);
    Ok(out)
}

pub mod symbols;
pub mod unix;

#[cfg(test)]
#[path = "coff_tests.rs"]
mod tests;

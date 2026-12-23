//! Module-definition (`.def`) files, read as `lib.exe` and `link.exe`
//! (MSVC 14.52) read them, and the import libraries `lib /DEF` makes of
//! them ([`imports`]).
//!
//! The grammar here is what `lib.exe` was measured to accept and reject,
//! one case at a time (a `.def` file each, as an error ends the file):
//!
//! **Lines and comments.** A file is lines (ending with `\n`, and a `\r`
//! before it is dropped); a NUL ends its line, the rest ignored (measured:
//! `  Ab\0 x @y` exports `Ab`, `LIBRARY fo\0o` names `fo.dll`). `;` starts a comment to the end of the line,
//! even inside quotes (`"a;b"` is `"a`), but in `VERSION` (below). White
//! space as C's `isspace` has it (with `\v`, `\f`, and `\r`) before a
//! line's first word is skipped, as is that after `EXPORTS` and `SECTIONS`
//! (measured: `\vLIBRARY foo` names `foo.dll`); words
//! are separated by spaces and tabs (`EXPORTS\vf` is one word). A line's first word is a statement
//! if it is one of `NAME`, `LIBRARY`, `EXPORTS`, `SECTIONS`, `HEAPSIZE`,
//! `STACKSIZE`, and `VERSION`, spelled in capitals; any other first word
//! is an entry of the `EXPORTS` or `SECTIONS` statement before it, or
//! else a statement `lib.exe` ignores with a warning (LNK4017, "statement
//! not supported for the target platform"): `DESCRIPTION`, `STUB`,
//! `SEGMENTS`, `CODE`, `DATA`, `IMPORTS`, `APPLOADER`, `EXETYPE`, and
//! anything else, `exports` in lower case too. An `EXPORTS` or `SECTIONS`
//! statement may have its first entry on its own line.
//!
//! **`NAME` and `LIBRARY`** `[name] [BASE=address] [WINDOWAPI]
//! [WINDOWCOMPAT]`: the module's name, its preferred base address, and
//! (for programs) its subsystem's flags. The name may be in double
//! quotes, which allows spaces; what follows the closing quote is part of
//! it (`"foo.dll"x` is `foo.dllx`), and an unclosed quote runs to the end
//! of the line. Single quotes are part of the name. Here C's white space
//! (`\v`, `\f`, and `\r` too) separates words (measured: `LIBRARY
//! foo\vWINDOWAPI`). A drive or directory
//! is dropped, with a warning (LNK4093). Without an extension, `NAME`'s
//! module is `name.exe` and `LIBRARY`'s `name.dll`; without a name, the
//! `.def` file's (`x.def` gives `x.dll`, for `NAME` too). `BASE` (in any
//! case) takes a number at once after `=` (`BASE = 1` is an error, as is
//! `BASE` alone, each naming `NAME`, after `LIBRARY` too: measured); any
//! other word is an error. A second `NAME` or `LIBRARY` is ignored, with
//! a warning (LNK4275).
//!
//! **Numbers** (`BASE`, `HEAPSIZE`, `STACKSIZE`) are read as C's
//! `strtoll` with base 0 reads them: white space, an optional sign, then
//! `0x` and hex digits, `0` and octal digits, or decimal digits; at least
//! one digit (`0x` alone is an error), and what follows the digits is
//! ignored (`1k` is 1, `09` is 0). `BASE=010` was measured to be 8. A value
//! outside a signed 64-bit number is the nearest one (measured:
//! `0xFFFFFFFFFFFFFFFF` is `0x7FFFFFFFFFFFFFFF`), and a negative one is
//! kept as its 64 bits (`-1` is `0xFFFFFFFFFFFFFFFF`).
//!
//! **`EXPORTS`**: each entry is
//! `name[=internal] [@ordinal [NONAME]] [DATA | CONSTANT] [PRIVATE | EXPORTAS name]`,
//! in that order (any other order is an error):
//!
//! - The name runs to a space, tab, or `=`; quotes are part of it, as are
//!   `@`, `,`, and the rest (`A@5` is a name). It may be empty (`=A`).
//! - `=internal`: spaces may be around the `=`. The internal name runs to
//!   the next space or tab, and may itself hold `=` (`A==B`'s is `=B`) or
//!   be empty (`A=`). One with a `.` is a forwarder (`other.Func`,
//!   `other.#5`, `other.dll.Func`).
//! - `@ordinal`: a decimal number as C's `strtoull` reads it (white
//!   space, a sign, digits; too large is `u64::MAX`, negative wraps), whose
//!   low 32 bits are from 1 to 65535 (else LNK1119, "not an export
//!   ordinal:"; measured: `@+5` is 5, `@4294967297` and `@-4294967295` are
//!   1), after `@` or after `@` and a space. What follows
//!   its digits in the word is ignored: `@5NONAME` is ordinal 5, and not
//!   `NONAME` (it is imported by ordinal, and counts among the named
//!   exports for the other imports' hints). `NONAME` only follows an
//!   ordinal.
//! - `DATA` and `CONSTANT` (obsolete, with a warning LNK4087), `PRIVATE`,
//!   `NONAME`, and `EXPORTAS` are keywords in any case (`data` too). As an
//!   entry's first word they are names (an export named `DATA`), as are
//!   `DESCRIPTION` and the other ignored statements; the seven statement
//!   words end the `EXPORTS` list.
//! - An export named again is ignored, with a warning (LNK4197) if its
//!   specification differs; two names with one ordinal are an error
//!   (LNK1121).
//!
//! **`SECTIONS`**: each entry is a section's name and any of `READ`,
//! `WRITE`, `EXECUTE`, `SHARED`, `DISCARDABLE`, `READONLY`, `READWRITE`,
//! `EXECUTEONLY`, `EXECUTEREAD`, and `NONSHARED`, in any case, or none.
//! Anything else is an error: `CLASS`, `PRELOAD`, `NONDISCARDABLE`,
//! `SINGLE`, `IOPL`, `MOVEABLE`, a quoted name.
//!
//! **`HEAPSIZE` and `STACKSIZE`** `[reserve][,commit]`: the reserve, a
//! comma and the commit, or both, the comma at once after the reserve's
//! digits (white space may come before each number: `5, 3`). Another
//! comma after the reserve is an error (`4096 , 512`, `5x,3`, `12 34,5`);
//! other text after it is ignored (`12 34` is 12, `100 EXPORTS` starts no
//! exports), as is what follows the commit's digits (`5,3 ,4`). A commit
//! above the reserve is an error (LNK1229).
//!
//! **`VERSION`** `major[.minor]`: each a decimal number read as the
//! ordinals are (white space before it, a sign; measured: `+5`, `1. 2`,
//! and `-4294967295` for 1) whose low 32 bits are at most 65535, and
//! nothing else to the end of the line: neither spaces nor a comment
//! after it.
//!
//! `llvm-lib` (LLVM 24) reads a different grammar: it rejects the ignored
//! statements (`DESCRIPTION`, `STUB`, ...), `SECTIONS`, and keywords not
//! in capitals, takes quotes as quoting in `EXPORTS`, and reads `A==B` as
//! `A EXPORTAS B`. That grammar is the `llvm` module's, not [`parse`]'s.
//!
//! # Evidence
//!
//! Covers `.def` files as `lib.exe` and `llvm-lib` read them, the import
//! libraries each makes of them (with `/EXPORT` options and objects'
//! directives too: descriptor objects, import objects, the index), and
//! the export file `lib /DEF` writes. Leaves out: linking (what `link.exe`
//! makes of a `.def` file or an export file is the linker's).
//!
//! Its oracles, and how they're checked:
//!
//! - `lib.exe /DEF` (MSVC 14.52): the grammar above, measured a case at a
//!   time, is `src/tests.rs`'s (CI: what `lib.exe` accepted is accepted
//!   with the same meaning, what it rejected rejected with the same error);
//!   `tests/lib_exe.rs` (CI) reads tools/coff/archives/def's `.def` files
//!   and checks what it plans against the import libraries `lib.exe` made
//!   of them (testdata/coff/archives/def-*.lib:
//!   `import_libraries_as_lib_exe_makes_them`, `dll_names`), and writes
//!   each again whole, byte for byte
//!   (`whole_libraries_as_lib_exe_writes_them`); the descriptor objects
//!   (`the_fixtures_descriptors`) and the export file's ordinals and
//!   directives, as measured (`ordinals_as_measured`,
//!   `directives_as_measured`), in the unit tests.
//! - `llvm-lib /DEF` (LLVM 24): the unit tests of `llvm` (CI) write
//!   `llvm-lib`'s libraries of the fixtures again byte for byte
//!   (`the_fixtures`), and check its grammar (`grammar`, `numbers`,
//!   `paths`, `weak_externals`).
//! - Damage: the `moduledef` fuzz target (both grammars, the import
//!   libraries each tool makes read back, the export file), its fixed
//!   findings replayed by apps/fuzz's `regressions` test (CI;
//!   `nul_ends_the_line` came of one).
//!
//! # Provenance
//!
//! `llvm` ports LLVM's `COFFModuleDefinition.cpp` (the grammar) and
//! `COFFImportFile.cpp` (`writeImportLibrary`), function by function (its
//! ARM64EC manglings, `Mangler.cpp`'s, are `turbonop_coff::arm64ec`'s), as
//! of LLVM 24
//! (llvm-project `c74b358f44c3`) (Apache License 2.0 with LLVM
//! Exceptions: see LICENSE-LLVM).

#![no_std]
#![warn(missing_docs)]

#[cfg(test)]
use turbonop_global_alloc as _;

extern crate alloc;

pub mod descriptors;
pub mod exp;
pub mod exports;
pub mod imports;
pub mod library;
pub mod llvm;
pub mod option;

use alloc::borrow::Cow;
use alloc::vec::Vec;
use core::fmt;

/// `NAME` or `LIBRARY`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ModuleKind {
    /// `NAME`: a program (`.exe`).
    Name,
    /// `LIBRARY`: a DLL.
    Library,
}

/// The module a `NAME` or `LIBRARY` statement names.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Module<'a> {
    /// Which statement it was.
    pub kind: ModuleKind,
    /// The name, without quotes, drive, or directory; `None` if none was
    /// given.
    pub name: Option<Cow<'a, [u8]>>,
    /// `BASE=`.
    pub base: Option<u64>,
    /// `WINDOWAPI`.
    pub windowapi: bool,
    /// `WINDOWCOMPAT`.
    pub windowcompat: bool,
    /// Whether the name was in quotes (closed ones).
    pub quoted: bool,
    /// `BASE=`, `WINDOWAPI`, and `WINDOWCOMPAT`, in order (each is a
    /// directive of the export file's: see [`ModuleDefinition::statements`]).
    pub options: Vec<ModuleOption>,
    /// Its line (from 1).
    pub line: usize,
}

/// An option of `NAME` or `LIBRARY`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ModuleOption {
    /// `BASE=address`.
    Base(u64),
    /// `WINDOWAPI`.
    WindowApi,
    /// `WINDOWCOMPAT`.
    WindowCompat,
}

/// A statement that gives the export file a linker directive, in the
/// order of the file.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Statement {
    /// The first `NAME` or `LIBRARY` ([`ModuleDefinition::module`]).
    Module,
    /// `HEAPSIZE`.
    Heap(Sizes),
    /// `STACKSIZE`.
    Stack(Sizes),
    /// `VERSION`.
    Version(Version),
    /// An entry of `SECTIONS`, by its place in
    /// [`ModuleDefinition::sections`].
    Section(usize),
}

impl Module<'_> {
    /// The module's file name: its name, with `.exe` (`NAME`) or `.dll`
    /// (`LIBRARY`) added if it has no `.`; or, without a name, the `.def`
    /// file's name without its extension (`def_stem`) and `.dll`.
    pub fn file_name(&self, def_stem: &[u8]) -> Vec<u8> {
        match &self.name {
            Some(name) => {
                let mut v = name.to_vec();
                if !name.contains(&b'.') {
                    v.extend_from_slice(match self.kind {
                        ModuleKind::Name => b".exe",
                        ModuleKind::Library => b".dll",
                    });
                }
                v
            }
            None => default_file_name(def_stem),
        }
    }
}

/// The module's file name when no name is given: the `.def` file's name
/// without its extension, and `.dll`.
fn default_file_name(def_stem: &[u8]) -> Vec<u8> {
    let mut v = def_stem.to_vec();
    v.extend_from_slice(b".dll");
    v
}

/// What an export is.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ExportKind {
    /// Code (no keyword).
    Code,
    /// `DATA`.
    Data,
    /// `CONSTANT`.
    Constant,
}

/// One entry of `EXPORTS`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Export<'a> {
    /// The name the module exports it by (and the import library's).
    pub name: &'a [u8],
    /// `=internal`: the module's own symbol, or a forwarder.
    pub internal: Option<&'a [u8]>,
    /// `@ordinal`.
    pub ordinal: Option<u16>,
    /// `NONAME`.
    pub noname: bool,
    /// Code, `DATA`, or `CONSTANT`.
    pub kind: ExportKind,
    /// `PRIVATE`: not in the import library.
    pub private: bool,
    /// `EXPORTAS name`: the name to export it as.
    pub export_as: Option<&'a [u8]>,
    /// Its line (from 1).
    pub line: usize,
}

impl<'a> Export<'a> {
    /// For a forwarder (an internal name holding `.`), the module and the
    /// export or `#ordinal` it forwards to, split at the last `.`.
    pub fn forwarder(&self) -> Option<(&'a [u8], &'a [u8])> {
        let internal = self.internal?;
        let dot = internal.iter().rposition(|&b| b == b'.')?;
        Some((&internal[..dot], &internal[dot + 1..]))
    }

    /// Whether `other` exports the same way (all but the line).
    fn same_as(&self, other: &Export<'_>) -> bool {
        (
            self.name,
            self.internal,
            self.ordinal,
            self.noname,
            self.kind,
            self.private,
            self.export_as,
        ) == (
            other.name,
            other.internal,
            other.ordinal,
            other.noname,
            other.kind,
            other.private,
            other.export_as,
        )
    }
}

/// A section attribute of `SECTIONS`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum SectionAttribute {
    /// `READ`.
    Read,
    /// `WRITE`.
    Write,
    /// `EXECUTE`.
    Execute,
    /// `SHARED`.
    Shared,
    /// `DISCARDABLE`.
    Discardable,
    /// `READONLY`.
    ReadOnly,
    /// `READWRITE`.
    ReadWrite,
    /// `EXECUTEONLY`.
    ExecuteOnly,
    /// `EXECUTEREAD`.
    ExecuteRead,
    /// `NONSHARED`.
    NonShared,
}

impl SectionAttribute {
    const ALL: [(&'static [u8], SectionAttribute); 10] = [
        (b"READ", SectionAttribute::Read),
        (b"WRITE", SectionAttribute::Write),
        (b"EXECUTE", SectionAttribute::Execute),
        (b"SHARED", SectionAttribute::Shared),
        (b"DISCARDABLE", SectionAttribute::Discardable),
        (b"READONLY", SectionAttribute::ReadOnly),
        (b"READWRITE", SectionAttribute::ReadWrite),
        (b"EXECUTEONLY", SectionAttribute::ExecuteOnly),
        (b"EXECUTEREAD", SectionAttribute::ExecuteRead),
        (b"NONSHARED", SectionAttribute::NonShared),
    ];

    /// The attribute `word` names, in any case.
    pub fn parse(word: &[u8]) -> Option<Self> {
        Self::ALL
            .iter()
            .find(|(w, _)| w.eq_ignore_ascii_case(word))
            .map(|&(_, a)| a)
    }
}

/// One entry of `SECTIONS`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Section<'a> {
    /// The section's name.
    pub name: &'a [u8],
    /// Its attributes, in order.
    pub attributes: Vec<SectionAttribute>,
    /// Its line (from 1).
    pub line: usize,
}

impl Section<'_> {
    /// Its attributes as `/SECTION`'s letters, each once, in the order
    /// `D`, `E`, `R`, `S`, `W` (`READONLY` is `R`, `READWRITE` `RW`,
    /// `EXECUTEONLY` `E`, `EXECUTEREAD` `ER`, `NONSHARED` none): the export
    /// file's directive, and what a linker gives the section.
    pub fn letters(&self) -> Vec<u8> {
        let (mut d, mut e, mut r, mut sh, mut w) = (false, false, false, false, false);
        for a in &self.attributes {
            match a {
                SectionAttribute::Read | SectionAttribute::ReadOnly => r = true,
                SectionAttribute::Write => w = true,
                SectionAttribute::ReadWrite => (r, w) = (true, true),
                SectionAttribute::Execute | SectionAttribute::ExecuteOnly => e = true,
                SectionAttribute::ExecuteRead => (e, r) = (true, true),
                SectionAttribute::Shared => sh = true,
                SectionAttribute::Discardable => d = true,
                SectionAttribute::NonShared => {}
            }
        }
        [(d, b'D'), (e, b'E'), (r, b'R'), (sh, b'S'), (w, b'W')]
            .iter()
            .filter(|(on, _)| *on)
            .map(|&(_, l)| l)
            .collect()
    }
}

/// `HEAPSIZE` or `STACKSIZE`: a reserve, a commit, or both.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct Sizes {
    /// The reserve.
    pub reserve: Option<u64>,
    /// The commit.
    pub commit: Option<u64>,
}

/// `VERSION major[.minor]`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct Version {
    /// The major version.
    pub major: u16,
    /// The minor version (0 if not given).
    pub minor: u16,
}

/// What `lib.exe` warns of, and ignores.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Warning<'a> {
    /// A statement it doesn't support (LNK4017), by its first word.
    Ignored {
        /// The line.
        line: usize,
        /// Its first word.
        statement: &'a [u8],
    },
    /// A second `NAME` or `LIBRARY` (LNK4275).
    SecondModule {
        /// The line.
        line: usize,
    },
    /// A module name's drive or directory, dropped (LNK4093).
    DirectoryIgnored {
        /// The line.
        line: usize,
    },
    /// `CONSTANT` (LNK4087: obsolete).
    Constant {
        /// The line.
        line: usize,
    },
    /// An export named again with a different specification (LNK4197);
    /// the first is used.
    DuplicateExport {
        /// The later entry's line.
        line: usize,
        /// The name.
        name: &'a [u8],
    },
}

/// Why a file can't be read (each one of `lib.exe`'s fatal errors).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ParseError<'a> {
    /// A word that doesn't belong (LNK1118, "syntax error in '...'
    /// statement").
    Syntax {
        /// The line.
        line: usize,
        /// The statement (or the export's word) `lib.exe` names.
        word: &'a [u8],
    },
    /// An ordinal that isn't a number from 1 to 65535 (LNK1119).
    InvalidOrdinal {
        /// The line.
        line: usize,
        /// What follows the `@`.
        text: &'a [u8],
    },
    /// Two exports with one ordinal (LNK1121).
    DuplicateOrdinal {
        /// The ordinal.
        ordinal: u16,
    },
    /// A commit above the reserve (LNK1229).
    CommitAboveReserve {
        /// The line.
        line: usize,
    },
}

impl fmt::Display for ParseError<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let s = |b: &[u8]| alloc::string::String::from_utf8_lossy(b).into_owned();
        match self {
            ParseError::Syntax { line, word } => {
                write!(f, "line {line}: syntax error in '{}'", s(word))
            }
            ParseError::InvalidOrdinal { line, text } => {
                write!(f, "line {line}: not an export ordinal: '{}'", s(text))
            }
            ParseError::DuplicateOrdinal { ordinal } => {
                write!(f, "two exports have ordinal {ordinal}")
            }
            ParseError::CommitAboveReserve { line } => {
                write!(f, "line {line}: commit size greater than reserve size")
            }
        }
    }
}

impl core::error::Error for ParseError<'_> {}

/// A module-definition file, as read.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ModuleDefinition<'a> {
    /// The first `NAME` or `LIBRARY`.
    pub module: Option<Module<'a>>,
    /// Every `EXPORTS` entry, in order (duplicates too: see
    /// [`exports`](Self::exports)).
    pub entries: Vec<Export<'a>>,
    /// Every `SECTIONS` entry, in order.
    pub sections: Vec<Section<'a>>,
    /// The last `HEAPSIZE`.
    pub heap: Option<Sizes>,
    /// The last `STACKSIZE`.
    pub stack: Option<Sizes>,
    /// The last `VERSION`.
    pub version: Option<Version>,
    /// The statements that give the export file directives, in order.
    pub statements: Vec<Statement>,
    /// What `lib.exe` warns of.
    pub warnings: Vec<Warning<'a>>,
}

impl<'a> ModuleDefinition<'a> {
    /// The exports, each name once (its first entry), in order.
    pub fn exports(&self) -> Vec<Export<'a>> {
        let mut seen: alloc::collections::BTreeSet<&[u8]> = alloc::collections::BTreeSet::new();
        self.entries
            .iter()
            .filter(|e| seen.insert(e.name))
            .copied()
            .collect()
    }

    /// The module's file name (see [`Module::file_name`]).
    pub fn file_name(&self, def_stem: &[u8]) -> Vec<u8> {
        self.module
            .as_ref()
            .map_or_else(|| default_file_name(def_stem), |m| m.file_name(def_stem))
    }
}

/// Whether `b` separates words: a space or a tab.
fn is_space(b: u8) -> bool {
    b == b' ' || b == b'\t'
}

/// The words of `s`, split at spaces and tabs.
fn words(s: &[u8]) -> impl Iterator<Item = &[u8]> {
    s.split(|&b| is_space(b)).filter(|w| !w.is_empty())
}

/// Whether `b` is white space as C's `isspace` has it: a space, a tab, a
/// line feed, a vertical tab, a form feed, or a carriage return.
fn is_c_space(b: u8) -> bool {
    matches!(b, b' ' | b'\t' | b'\n' | b'\x0B' | b'\x0C' | b'\r')
}

/// A decimal number as the C runtime's `strtoull` reads it with base 10,
/// and the bytes it takes: white space ([`is_c_space`]), an optional sign,
/// and digits. A value past `u64::MAX` is `u64::MAX`, whatever its sign; a
/// negative one wraps. `None` without a digit.
fn decimal_prefix(s: &[u8]) -> Option<(u64, usize)> {
    let start = s.len() - trim_start_c_space(s).len();
    let (negative, sign) = match s.get(start) {
        Some(b'-') => (true, 1),
        Some(b'+') => (false, 1),
        _ => (false, 0),
    };
    let at = start + sign;
    let digits = s.get(at..).unwrap_or_default();
    let count = digits.iter().take_while(|b| b.is_ascii_digit()).count();
    if count == 0 {
        return None;
    }
    let value = digits.iter().take(count).try_fold(0u64, |v, &d| {
        v.checked_mul(10)?.checked_add(u64::from(d - b'0'))
    });
    let value = match value {
        None => u64::MAX,
        Some(v) if negative => v.wrapping_neg(),
        Some(v) => v,
    };
    Some((value, at + count))
}

/// The low 32 bits of `value`, which `lib.exe` keeps of the numbers it
/// reads as ordinals and versions.
fn low_32_bits(value: u64) -> u32 {
    let [a, b, c, d, ..] = value.to_le_bytes();
    u32::from_le_bytes([a, b, c, d])
}

/// An export ordinal as `lib.exe` reads one, in a `.def` file and in
/// `/EXPORT`: a decimal number ([`decimal_prefix`], what follows it
/// ignored) whose low 32 bits are from 1 to 65535.
fn export_ordinal(text: &[u8]) -> Option<u16> {
    let (value, _) = decimal_prefix(text)?;
    u16::try_from(low_32_bits(value)).ok().filter(|&o| o != 0)
}

/// `s` without the white space ([`is_c_space`]) it starts with.
fn trim_start_c_space(s: &[u8]) -> &[u8] {
    let at = s.iter().position(|&b| !is_c_space(b)).unwrap_or(s.len());
    &s[at..]
}

/// `s` without the spaces and tabs it starts with.
fn skip_space(s: &[u8]) -> &[u8] {
    let at = s.iter().position(|&b| !is_space(b)).unwrap_or(s.len());
    &s[at..]
}

/// A number as the C runtime's `strtoll` reads it with base 0: `None`
/// without a digit. What follows the digits is ignored.
fn number(s: &[u8]) -> Option<u64> {
    number_prefix(s).map(|(v, _)| v)
}

/// A number at the start of `s` as `strtoll` with base 0 reads it, and the
/// bytes it takes: white space ([`is_c_space`]), an optional sign, then
/// `0x` and hex digits, `0` and octal digits, or decimal digits. A value
/// outside `i64` is `i64::MAX` or `i64::MIN`; the result is the `i64`'s
/// bits (`-1` is `u64::MAX`).
fn number_prefix(s: &[u8]) -> Option<(u64, usize)> {
    let whole = s.len();
    let s = trim_start_c_space(s);
    let (negative, s) = match s.split_first() {
        Some((b'-', rest)) => (true, rest),
        Some((b'+', rest)) => (false, rest),
        _ => (false, s),
    };
    let (radix, digits) = match s {
        [b'0', b'x' | b'X', rest @ ..] => (16, rest),
        [b'0', ..] => (8, s),
        _ => (10, s),
    };
    let mut magnitude = Some(0u64);
    let mut count = 0;
    for &b in digits {
        let Some(d) = char::from(b).to_digit(radix) else {
            break;
        };
        magnitude = magnitude
            .and_then(|m| m.checked_mul(u64::from(radix)))
            .and_then(|m| m.checked_add(u64::from(d)));
        count += 1;
    }
    let value = match (negative, magnitude) {
        (false, Some(m)) => m.min(i64::MAX.unsigned_abs()),
        (false, None) => i64::MAX.unsigned_abs(),
        (true, Some(m)) if m <= i64::MIN.unsigned_abs() => m.wrapping_neg(),
        // `i64::MIN`'s bits.
        (true, _) => i64::MIN.unsigned_abs(),
    };
    let used = whole - digits.len() + count;
    (count > 0).then_some((value, used))
}

/// The last part of an export read, in a `.def` file or `/EXPORT`: each
/// part may follow only those before it in this order.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum ExportPart {
    /// The name (and internal name): anything may follow.
    Name,
    /// The ordinal: `NONAME` may follow it.
    Ordinal,
    /// `NONAME`.
    NoName,
    /// `DATA` or `CONSTANT`.
    Kind,
    /// `PRIVATE` or `EXPORTAS`: nothing may follow.
    Last,
}

/// The statements' words.
const STATEMENTS: [&[u8]; 7] = [
    b"NAME",
    b"LIBRARY",
    b"EXPORTS",
    b"SECTIONS",
    b"HEAPSIZE",
    b"STACKSIZE",
    b"VERSION",
];

/// What a line that isn't a statement is.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Mode {
    /// An ignored statement (LNK4017).
    Top,
    /// An entry of `EXPORTS`.
    Exports,
    /// An entry of `SECTIONS`.
    Sections,
}

/// Reads a module-definition file.
pub fn parse(text: &[u8]) -> Result<ModuleDefinition<'_>, ParseError<'_>> {
    let (def, error) = parse_reporting(text);
    match error {
        Some(e) => Err(e),
        None => Ok(def),
    }
}

/// Reads a module-definition file as a linker reports it: what was read
/// up to the error that ends it (its warnings to be said before the
/// error, as `lib.exe` and `link.exe` say them), and that error, if any.
pub fn parse_reporting(text: &[u8]) -> (ModuleDefinition<'_>, Option<ParseError<'_>>) {
    let mut def = ModuleDefinition::default();
    let error = parse_into(text, &mut def).err();
    (def, error)
}

/// Reads `text` into `def`, which holds what was read when an error ends
/// it.
fn parse_into<'a>(text: &'a [u8], def: &mut ModuleDefinition<'a>) -> Result<(), ParseError<'a>> {
    let mut mode = Mode::Top;
    for (i, raw) in text.split(|&b| b == b'\n').enumerate() {
        let line = i + 1;
        // (A NUL ends the line: `lib.exe` reads what is before it.)
        let raw = &raw[..raw.iter().position(|&b| b == 0).unwrap_or(raw.len())];
        let raw = raw.strip_suffix(b"\r").unwrap_or(raw);
        let content = &raw[..raw.iter().position(|&b| b == b';').unwrap_or(raw.len())];
        // (White space as C has it starts a line, and words end at spaces
        // and tabs.)
        let content = trim_start_c_space(content);
        let Some(first) = words(content).next() else {
            continue;
        };
        if !STATEMENTS.contains(&first) {
            match mode {
                Mode::Exports => def.entries.push(export(content, line, &mut def.warnings)?),
                Mode::Sections => {
                    def.sections.push(section(content, line)?);
                    def.statements
                        .push(Statement::Section(def.sections.len() - 1));
                }
                Mode::Top => def.warnings.push(Warning::Ignored {
                    line,
                    statement: first,
                }),
            }
            continue;
        }
        // The statement's arguments: what follows its word.
        let rest = &content[first.len()..];
        mode = Mode::Top;
        match first {
            b"NAME" | b"LIBRARY" => {
                if def.module.is_some() {
                    def.warnings.push(Warning::SecondModule { line });
                } else {
                    let kind = if first == b"NAME" {
                        ModuleKind::Name
                    } else {
                        ModuleKind::Library
                    };
                    def.module = Some(module(kind, first, rest, line, &mut def.warnings)?);
                    def.statements.push(Statement::Module);
                }
            }
            b"EXPORTS" => {
                mode = Mode::Exports;
                let rest = trim_start_c_space(rest);
                if !rest.is_empty() {
                    def.entries.push(export(rest, line, &mut def.warnings)?);
                }
            }
            b"SECTIONS" => {
                mode = Mode::Sections;
                let rest = trim_start_c_space(rest);
                if !rest.is_empty() {
                    def.sections.push(section(rest, line)?);
                    def.statements
                        .push(Statement::Section(def.sections.len() - 1));
                }
            }
            b"HEAPSIZE" => {
                let v = sizes(first, rest, line)?;
                def.heap = Some(v);
                def.statements.push(Statement::Heap(v));
            }
            b"STACKSIZE" => {
                let v = sizes(first, rest, line)?;
                def.stack = Some(v);
                def.statements.push(Statement::Stack(v));
            }
            _ => {
                // VERSION: the raw line, its comment and spaces included.
                let start = raw.len() - content.len() + first.len();
                let raw_rest = skip_space(&raw[start..]);
                let v = version(raw_rest).ok_or(ParseError::Syntax {
                    line,
                    word: b"VERSION",
                })?;
                def.version = Some(v);
                def.statements.push(Statement::Version(v));
            }
        }
    }
    // Each name's first entry counts; two of them with one ordinal are an
    // error. (The entries' indices sorted by name, stably, put each name's
    // first entry at the head of its run: no tree of tens of thousands of
    // names to search.)
    let entries = &def.entries;
    let mut by_name: Vec<usize> = (0..entries.len()).collect();
    by_name.sort_by(|&a, &b| entries[a].name.cmp(entries[b].name));
    let mut first_of: Vec<usize> = (0..entries.len()).collect();
    for run in by_name.chunk_by(|&a, &b| entries[a].name == entries[b].name) {
        if let Some((&head, rest)) = run.split_first() {
            for &i in rest {
                first_of[i] = head;
            }
        }
    }
    let mut ordinal_taken = alloc::vec![false; usize::from(u16::MAX) + 1];
    for (i, e) in entries.iter().enumerate() {
        let head = first_of[i];
        if head != i {
            if !entries[head].same_as(e) {
                def.warnings.push(Warning::DuplicateExport {
                    line: e.line,
                    name: e.name,
                });
            }
        } else if let Some(o) = e.ordinal {
            let taken = &mut ordinal_taken[usize::from(o)];
            if *taken {
                return Err(ParseError::DuplicateOrdinal { ordinal: o });
            }
            *taken = true;
        }
    }
    Ok(())
}

/// The `NAME` or `LIBRARY` statement (`statement_word`) whose arguments are
/// `rest`.
fn module<'a>(
    kind: ModuleKind,
    statement_word: &'a [u8],
    rest: &'a [u8],
    line: usize,
    warnings: &mut Vec<Warning<'a>>,
) -> Result<Module<'a>, ParseError<'a>> {
    // (Here C's white space separates words: `\v`, `\f`, and `\r` too.)
    let s = trim_start_c_space(rest);
    // The name: a quoted part, then up to white space.
    // (An unclosed quote quotes nothing, for the export file: measured.)
    let quoted = s.first() == Some(&b'"') && s[1..].contains(&b'"');
    let (name, after): (Option<Cow<'a, [u8]>>, &'a [u8]) = if let Some(q) = s.strip_prefix(b"\"") {
        let close = q.iter().position(|&b| b == b'"');
        let quoted = &q[..close.unwrap_or(q.len())];
        let tail = close.map_or(&q[q.len()..], |c| &q[c + 1..]);
        let end = tail
            .iter()
            .position(|&b| is_c_space(b))
            .unwrap_or(tail.len());
        let name = if end == 0 {
            Cow::Borrowed(quoted)
        } else {
            let mut v = quoted.to_vec();
            v.extend_from_slice(&tail[..end]);
            Cow::Owned(v)
        };
        (Some(name), &tail[end..])
    } else {
        let end = s.iter().position(|&b| is_c_space(b)).unwrap_or(s.len());
        ((end > 0).then_some(Cow::Borrowed(&s[..end])), &s[end..])
    };
    let name = name.map(
        |n| match n.iter().rposition(|&b| matches!(b, b'\\' | b'/' | b':')) {
            Some(at) => {
                warnings.push(Warning::DirectoryIgnored { line });
                match n {
                    Cow::Borrowed(b) => Cow::Borrowed(&b[at + 1..]),
                    Cow::Owned(v) => Cow::Owned(v[at + 1..].to_vec()),
                }
            }
            None => n,
        },
    );
    let mut statement = Module {
        kind,
        name,
        base: None,
        windowapi: false,
        windowcompat: false,
        quoted,
        options: Vec::new(),
        line,
    };
    let error = ParseError::Syntax {
        line,
        word: statement_word,
    };
    // (`lib.exe` names `NAME` in `BASE`'s errors, `LIBRARY`'s too.)
    let base_error = ParseError::Syntax {
        line,
        word: b"NAME",
    };
    for word in after
        .split(|&b| is_c_space(b))
        .filter(|word| !word.is_empty())
    {
        let base = match word.split_at_checked(4) {
            Some((keyword, tail)) if keyword.eq_ignore_ascii_case(b"BASE") => {
                tail.strip_prefix(b"=").or(tail.is_empty().then_some(tail))
            }
            _ => None,
        };
        if let Some(number_text) = base {
            let base = number(number_text).ok_or(base_error)?;
            statement.base = Some(base);
            statement.options.push(ModuleOption::Base(base));
        } else if word.eq_ignore_ascii_case(b"WINDOWAPI") {
            statement.windowapi = true;
            statement.options.push(ModuleOption::WindowApi);
        } else if word.eq_ignore_ascii_case(b"WINDOWCOMPAT") {
            statement.windowcompat = true;
            statement.options.push(ModuleOption::WindowCompat);
        } else {
            return Err(error);
        }
    }
    Ok(statement)
}

/// The `EXPORTS` entry `s`.
fn export<'a>(
    s: &'a [u8],
    line: usize,
    warnings: &mut Vec<Warning<'a>>,
) -> Result<Export<'a>, ParseError<'a>> {
    let s = skip_space(s);
    let end = s
        .iter()
        .position(|&b| is_space(b) || b == b'=')
        .unwrap_or(s.len());
    let mut entry = Export {
        name: &s[..end],
        internal: None,
        ordinal: None,
        noname: false,
        kind: ExportKind::Code,
        private: false,
        export_as: None,
        line,
    };
    let mut rest = skip_space(&s[end..]);
    if let Some(r) = rest.strip_prefix(b"=") {
        let r = skip_space(r);
        let end = r.iter().position(|&b| is_space(b)).unwrap_or(r.len());
        entry.internal = Some(&r[..end]);
        rest = &r[end..];
    }
    let mut part = ExportPart::Name;
    let mut words = words(rest);
    while let Some(word) = words.next() {
        let error = ParseError::Syntax { line, word };
        let is = |keyword: &[u8]| word.eq_ignore_ascii_case(keyword);
        if let Some(text) = word.strip_prefix(b"@") {
            if part != ExportPart::Name {
                return Err(error);
            }
            let text = if text.is_empty() {
                words.next().unwrap_or(&[])
            } else {
                text
            };
            let ordinal = export_ordinal(text).ok_or(ParseError::InvalidOrdinal { line, text })?;
            entry.ordinal = Some(ordinal);
            part = ExportPart::Ordinal;
        } else if is(b"NONAME") {
            if part != ExportPart::Ordinal {
                return Err(error);
            }
            entry.noname = true;
            part = ExportPart::NoName;
        } else if is(b"DATA") || is(b"CONSTANT") {
            if part > ExportPart::NoName {
                return Err(error);
            }
            if is(b"CONSTANT") {
                entry.kind = ExportKind::Constant;
                warnings.push(Warning::Constant { line });
            } else {
                entry.kind = ExportKind::Data;
            }
            part = ExportPart::Kind;
        } else if is(b"PRIVATE") {
            if part > ExportPart::Kind {
                return Err(error);
            }
            entry.private = true;
            part = ExportPart::Last;
        } else if is(b"EXPORTAS") {
            if part > ExportPart::Kind {
                return Err(error);
            }
            entry.export_as = Some(words.next().ok_or(error)?);
            part = ExportPart::Last;
        } else {
            return Err(error);
        }
    }
    Ok(entry)
}

/// The `SECTIONS` entry `s`.
fn section(s: &[u8], line: usize) -> Result<Section<'_>, ParseError<'_>> {
    let mut words = words(s);
    let name = words.next().unwrap_or(&[]);
    let attributes = words
        .map(|w| {
            SectionAttribute::parse(w).ok_or(ParseError::Syntax {
                line,
                word: b"SECTIONS",
            })
        })
        .collect::<Result<Vec<_>, _>>()?;
    if name.first() == Some(&b'"') {
        return Err(ParseError::Syntax {
            line,
            word: b"SECTIONS",
        });
    }
    Ok(Section {
        name,
        attributes,
        line,
    })
}

/// The `HEAPSIZE` or `STACKSIZE` statement (`word`) whose arguments are
/// `rest`.
fn sizes<'a>(word: &'a [u8], rest: &'a [u8], line: usize) -> Result<Sizes, ParseError<'a>> {
    let error = ParseError::Syntax { line, word };
    let (reserve, after) = match number_prefix(rest) {
        Some((value, used)) => (Some(value), &rest[used..]),
        None => {
            let start = trim_start_c_space(rest);
            if !start.starts_with(b",") {
                return Err(error);
            }
            (None, start)
        }
    };
    let commit = match after.strip_prefix(b",") {
        Some(c) => Some(number(c).ok_or(error)?),
        // A comma anywhere else after the reserve is an error; the rest is
        // ignored.
        None if after.contains(&b',') => return Err(error),
        None => None,
    };
    if let (Some(r), Some(c)) = (reserve, commit)
        && c > r
    {
        return Err(ParseError::CommitAboveReserve { line });
    }
    Ok(Sizes { reserve, commit })
}

/// `VERSION`'s argument: `major[.minor]`, each a decimal number
/// ([`decimal_prefix`]) whose low 32 bits are at most 65535, and nothing
/// else.
fn version(s: &[u8]) -> Option<Version> {
    let part = |p: &[u8]| -> Option<(u16, usize)> {
        let (value, used) = decimal_prefix(p)?;
        Some((u16::try_from(low_32_bits(value)).ok()?, used))
    };
    let (major, used) = part(s)?;
    let minor = match &s[used..] {
        [] => 0,
        [b'.', p @ ..] => match part(p)? {
            (minor, used) if used == p.len() => minor,
            _ => return None,
        },
        _ => return None,
    };
    Some(Version { major, minor })
}

#[cfg(test)]
mod tests;

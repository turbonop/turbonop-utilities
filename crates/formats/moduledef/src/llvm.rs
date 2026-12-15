//! `llvm-lib /def:`: LLVM's grammar of module-definition files
//! (`COFFModuleDefinition.cpp`) and its import-library writer
//! (`COFFImportFile.cpp`'s `writeImportLibrary`), followed as LLVM 24 (at
//! `c74b358f44c3`) has them.
//!
//! **The grammar.** The file is tokens: spaces, tabs, line ends, `\v`, and
//! `\f` separate them; `;` starts a comment to the end of the line; `=`,
//! `==`, and `,` are tokens of their own; `"..."` is a word (without its
//! quotes; an unclosed one runs to the end of the file); any other word
//! runs to `=`, `,`, `;`, a space, a tab, `\v`, or a line end. A NUL ends
//! the file. `BASE`, `CONSTANT`, `DATA`, `EXPORTS`, `EXPORTAS`, `HEAPSIZE`,
//! `LIBRARY`, `NAME`, `NONAME`, `PRIVATE`, `STACKSIZE`, and `VERSION` are
//! keywords, in capitals only. Statements:
//!
//! - `LIBRARY [name] [BASE = number]` and `NAME ...`: the first one with
//!   a name (or the first, if it has none) names the output: the name,
//!   with `.dll` (`LIBRARY`) or `.exe` (`NAME`) if it has no extension.
//! - `EXPORTS`, then exports until a token that isn't a word:
//!   `name [= internal] {@ordinal [NONAME] | DATA | CONSTANT | PRIVATE |
//!   == import} [EXPORTAS name]`, the middle ones in any order and number.
//!   `@n` or `@ n` is an ordinal (decimal); a word `@x` that isn't one ends
//!   the export (it is the next one's name). On x86, `_` is put before a
//!   name that isn't decorated (starts with `@` or `?`, or holds `@`) and
//!   (for `a=b`) isn't a forwarder, and before an undecorated internal
//!   name.
//! - `HEAPSIZE` and `STACKSIZE` `number [, number]`; `VERSION major[.minor]`.
//! - Anything else is an error ("unknown directive").
//!
//! Numbers are LLVM's `getAsInteger` with radix 0: `0x` (or `0X`) hex,
//! `0b` binary, `0o` or `0` and a digit octal, else decimal, all of the
//! word.
//!
//! **The writer.** Members in order: the three descriptor objects, then an
//! import for each export but the `PRIVATE` ones, in order (and an ARM64X
//! library's native exports' after), with these rules:
//!
//! - The symbol is the internal name if there is one (`a=b` imports `b` as
//!   `a`... as LLVM words it, the export `a`), else the name.
//! - `NONAME`: by ordinal. `EXPORTAS`: that name. `== import`: on x86 as
//!   `UNDECORATE` or `NOPREFIX` if either gives `import`; on ARM64EC as
//!   `EXPORTAS import`; by name if it is the symbol; otherwise, once every
//!   other export is made, a weak external (two, for code: `__imp_` and
//!   plain) aliasing the symbol to the import of `import` if there is one,
//!   else an import `EXPORTAS import`. Otherwise by name, but on x86
//!   `NOPREFIX` for a name with `_` and no `@`.
//! - On ARM64EC, code is mangled (`#f`, `$$h`), and imported `EXPORTAS` its
//!   plain name; a name that can't be demangled is an error.
//! - The hint is the ordinal, or 0.

use alloc::string::String;
use alloc::vec::Vec;

use core::mem::size_of;
use turbonop_archive::coff::Tool;

use turbonop_coff::raw::{FileHeader, NAME_SIZE, SectionHeader, Symbol as RawSymbol};
use turbonop_coff::{
    Machine, StorageClass, arm64ec, import_names, section_characteristics, weak_search,
};
use turbonop_coff_object::import_object::{ImportNameType, ImportObject, ImportType};

use crate::descriptors::{Descriptors, Stamp};
use crate::exports::exported_by;
use crate::library::Members;

/// An export, as LLVM's `COFFShortExport`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct ShortExport {
    /// `Name`: the internal name, if given (`a=b`'s `b`), else the name.
    pub name: Vec<u8>,
    /// `ExtName`: for `a=b`, `a`.
    pub ext_name: Vec<u8>,
    /// `ImportName`: `== import`.
    pub import_name: Vec<u8>,
    /// `ExportAs`.
    pub export_as: Vec<u8>,
    /// The ordinal (0 for none).
    pub ordinal: u16,
    /// `NONAME`.
    pub noname: bool,
    /// `DATA`.
    pub data: bool,
    /// `PRIVATE`.
    pub private: bool,
    /// `CONSTANT`.
    pub constant: bool,
}

/// A module definition, as LLVM's `COFFModuleDefinition`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct LlvmDefinition {
    /// The exports, in order (each as given: duplicates too).
    pub exports: Vec<ShortExport>,
    /// The output's name (`OutputFile`), empty if no `LIBRARY` or `NAME`.
    pub output_file: Vec<u8>,
    /// The last `LIBRARY` or `NAME`'s name (`ImportName`).
    pub import_name: Vec<u8>,
    /// `BASE=`.
    pub image_base: u64,
    /// `HEAPSIZE`.
    pub heap: (u64, u64),
    /// `STACKSIZE`.
    pub stack: (u64, u64),
    /// `VERSION`.
    pub version: (u32, u32),
}

/// Why LLVM can't read a file: its message (which `llvm-lib` doesn't print:
/// it prints the error code's, "Invalid data was encountered while parsing
/// the file").
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct LlvmParseError(pub String);

/// What a token is (LLVM's `Kind`): the end, a word, punctuation, or a
/// keyword (the rest).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum TokenKind {
    /// None read yet.
    Unknown,
    /// The end of the file (or a NUL).
    Eof,
    /// A word.
    Identifier,
    /// `,`.
    Comma,
    /// `=`.
    Equal,
    /// `==`.
    EqualEqual,
    /// `BASE`.
    Base,
    /// `CONSTANT`.
    Constant,
    /// `DATA`.
    Data,
    /// `EXPORTS`.
    Exports,
    /// `EXPORTAS`.
    ExportAs,
    /// `HEAPSIZE`.
    Heapsize,
    /// `LIBRARY`.
    Library,
    /// `NAME`.
    Name,
    /// `NONAME`.
    Noname,
    /// `PRIVATE`.
    Private,
    /// `STACKSIZE`.
    Stacksize,
    /// `VERSION`.
    Version,
}

/// A token, and its text (a word's without quotes).
#[derive(Clone, Copy, Debug)]
struct Token<'a> {
    kind: TokenKind,
    value: &'a [u8],
}

/// LLVM's `Lexer`: the text not yet read.
struct Lexer<'a> {
    rest: &'a [u8],
}

/// LLVM's `StringRef::trim()`: " \t\n\v\f\r" at both ends.
fn trim(s: &[u8]) -> &[u8] {
    let ws = |b: &u8| matches!(b, b' ' | b'\t' | b'\n' | 0x0B | 0x0C | b'\r');
    let start = s.iter().position(|b| !ws(b)).unwrap_or(s.len());
    let end = s.iter().rposition(|b| !ws(b)).map_or(start, |e| e + 1);
    &s[start..end.max(start)]
}

impl<'a> Lexer<'a> {
    /// The next token (LLVM's `lex`).
    fn next_token(&mut self) -> Token<'a> {
        loop {
            self.rest = trim(self.rest);
            let Some(&c) = self.rest.first() else {
                return Token {
                    kind: TokenKind::Eof,
                    value: b"",
                };
            };
            match c {
                0 => {
                    return Token {
                        kind: TokenKind::Eof,
                        value: b"",
                    };
                }
                b';' => {
                    let end = self.rest.iter().position(|&b| b == b'\n');
                    self.rest = match end {
                        Some(e) => &self.rest[e..],
                        None => b"",
                    };
                }
                b'=' => {
                    self.rest = &self.rest[1..];
                    if let Some(rest) = self.rest.strip_prefix(b"=") {
                        self.rest = rest;
                        return Token {
                            kind: TokenKind::EqualEqual,
                            value: b"==",
                        };
                    }
                    return Token {
                        kind: TokenKind::Equal,
                        value: b"=",
                    };
                }
                b',' => {
                    self.rest = &self.rest[1..];
                    return Token {
                        kind: TokenKind::Comma,
                        value: b",",
                    };
                }
                b'"' => {
                    let s = &self.rest[1..];
                    let (word, rest) = match s.iter().position(|&b| b == b'"') {
                        Some(q) => (&s[..q], &s[q + 1..]),
                        None => (s, &s[s.len()..]),
                    };
                    self.rest = rest;
                    return Token {
                        kind: TokenKind::Identifier,
                        value: word,
                    };
                }
                _ => {
                    let end = self
                        .rest
                        .iter()
                        .position(|b| b"=,;\r\n \t\x0B".contains(b))
                        .unwrap_or(self.rest.len());
                    let word = &self.rest[..end];
                    self.rest = &self.rest[end..];
                    let kind = match word {
                        b"BASE" => TokenKind::Base,
                        b"CONSTANT" => TokenKind::Constant,
                        b"DATA" => TokenKind::Data,
                        b"EXPORTS" => TokenKind::Exports,
                        b"EXPORTAS" => TokenKind::ExportAs,
                        b"HEAPSIZE" => TokenKind::Heapsize,
                        b"LIBRARY" => TokenKind::Library,
                        b"NAME" => TokenKind::Name,
                        b"NONAME" => TokenKind::Noname,
                        b"PRIVATE" => TokenKind::Private,
                        b"STACKSIZE" => TokenKind::Stacksize,
                        b"VERSION" => TokenKind::Version,
                        _ => TokenKind::Identifier,
                    };
                    return Token { kind, value: word };
                }
            }
        }
    }
}

/// LLVM's `getAsInteger` for unsigned numbers: radix 0 senses `0x`, `0b`,
/// `0o`, and a leading `0`; the whole string must be digits, and the value
/// must fit `max`.
pub fn llvm_integer(s: &[u8], radix: u32, max: u64) -> Option<u64> {
    let mut s = s;
    let mut radix = radix;
    if radix == 0 {
        let lower = |i: usize| s.get(i).map(u8::to_ascii_lowercase);
        if s.len() >= 2 && s[0] == b'0' && lower(1) == Some(b'x') {
            s = &s[2..];
            radix = 16;
        } else if s.len() >= 2 && s[0] == b'0' && lower(1) == Some(b'b') {
            s = &s[2..];
            radix = 2;
        } else if s.starts_with(b"0o") {
            s = &s[2..];
            radix = 8;
        } else if s.len() > 1 && s[0] == b'0' && s[1].is_ascii_digit() {
            s = &s[1..];
            radix = 8;
        } else {
            radix = 10;
        }
    }
    if s.is_empty() {
        return None;
    }
    let mut v: u64 = 0;
    for &b in s {
        let d = match b {
            b'0'..=b'9' => u32::from(b - b'0'),
            b'a'..=b'z' => u32::from(b - b'a') + 10,
            b'A'..=b'Z' => u32::from(b - b'A') + 10,
            _ => return None,
        };
        if d >= radix {
            return None;
        }
        v = v.checked_mul(u64::from(radix))?.checked_add(u64::from(d))?;
    }
    (v <= max).then_some(v)
}

/// LLVM's `isDecorated` (not for MinGW).
fn is_decorated(s: &[u8]) -> bool {
    s.first() == Some(&b'@') || s.first() == Some(&b'?') || s.contains(&b'@')
}

/// `_` and `s`.
fn underscored(s: &[u8]) -> Vec<u8> {
    let mut v = Vec::with_capacity(s.len() + 1);
    v.push(b'_');
    v.extend_from_slice(s);
    v
}

/// `llvm::sys::path::filename` on Windows: the last component (after a
/// drive's `:` and any `\` or `/`); `.` if the path ends with a separator.
pub fn path_filename(p: &[u8]) -> &[u8] {
    let p = match p {
        [d, b':', rest @ ..] if d.is_ascii_alphabetic() => rest,
        _ => p,
    };
    if p.is_empty() {
        return p;
    }
    if matches!(p.last(), Some(b'\\' | b'/')) {
        return if p.iter().all(|&b| b == b'\\' || b == b'/') {
            &p[..1]
        } else {
            b"."
        };
    }
    let at = p
        .iter()
        .rposition(|&b| b == b'\\' || b == b'/')
        .map_or(0, |i| i + 1);
    &p[at..]
}

/// `llvm::sys::path::stem`: the file name without its last extension (but
/// `.` and `..` as they are).
pub fn path_stem(p: &[u8]) -> &[u8] {
    let f = path_filename(p);
    if f == b"." || f == b".." {
        return f;
    }
    match f.iter().rposition(|&b| b == b'.') {
        Some(at) => &f[..at],
        None => f,
    }
}

/// Whether `llvm::sys::path::has_extension` holds.
fn has_extension(p: &[u8]) -> bool {
    let f = path_filename(p);
    f != b"." && f != b".." && f.contains(&b'.')
}

/// LLVM's `Parser`: the tokens, one read ahead and those put back, and
/// what has been read.
struct Parser<'a> {
    lexer: Lexer<'a>,
    token: Token<'a>,
    stack: Vec<Token<'a>>,
    add_underscores: bool,
    definition: LlvmDefinition,
}

/// An error with `msg`.
fn error<T>(msg: impl Into<String>) -> Result<T, LlvmParseError> {
    Err(LlvmParseError(msg.into()))
}

/// `b` as text, for a message.
fn lossy(b: &[u8]) -> String {
    String::from_utf8_lossy(b).into_owned()
}

impl<'a> Parser<'a> {
    /// The next token, into `token`: one put back, or the lexer's.
    fn read(&mut self) {
        self.token = match self.stack.pop() {
            Some(t) => t,
            None => self.lexer.next_token(),
        };
    }

    /// Puts `token` back, to be read again.
    fn unget(&mut self) {
        self.stack.push(self.token);
    }

    /// A number (LLVM's `readAsInt`).
    fn read_int(&mut self) -> Result<u64, LlvmParseError> {
        self.read();
        if self.token.kind != TokenKind::Identifier {
            return error("integer expected");
        }
        llvm_integer(self.token.value, 0, u64::MAX)
            .ok_or_else(|| LlvmParseError("integer expected".into()))
    }

    /// One statement (LLVM's `parseOne`).
    fn parse_one(&mut self) -> Result<(), LlvmParseError> {
        self.read();
        match self.token.kind {
            TokenKind::Eof => Ok(()),
            TokenKind::Exports => loop {
                self.read();
                if self.token.kind != TokenKind::Identifier {
                    self.unget();
                    return Ok(());
                }
                self.parse_export()?;
            },
            TokenKind::Heapsize => {
                self.definition.heap = self.parse_numbers()?;
                Ok(())
            }
            TokenKind::Stacksize => {
                self.definition.stack = self.parse_numbers()?;
                Ok(())
            }
            TokenKind::Library | TokenKind::Name => {
                let dll = self.token.kind == TokenKind::Library;
                let name = self.parse_name()?;
                self.definition.import_name.clone_from(&name);
                if self.definition.output_file.is_empty() {
                    let mut out = name.clone();
                    if !has_extension(&name) {
                        out.extend_from_slice(if dll { b".dll" } else { b".exe" });
                    }
                    self.definition.output_file = out;
                }
                Ok(())
            }
            TokenKind::Version => self.parse_version(),
            _ => error(alloc::format!(
                "unknown directive: {}",
                lossy(self.token.value)
            )),
        }
    }

    /// One export, its name the token read (LLVM's `parseExport`).
    fn parse_export(&mut self) -> Result<(), LlvmParseError> {
        let mut e = ShortExport {
            name: self.token.value.to_vec(),
            ..Default::default()
        };
        self.read();
        if self.token.kind == TokenKind::Equal {
            self.read();
            if self.token.kind != TokenKind::Identifier {
                return error(alloc::format!(
                    "identifier expected, but got {}",
                    lossy(self.token.value)
                ));
            }
            e.ext_name = core::mem::take(&mut e.name);
            e.name = self.token.value.to_vec();
        } else {
            self.unget();
        }
        if self.add_underscores {
            if !is_decorated(&e.name) && (e.ext_name.is_empty() || !e.name.contains(&b'.')) {
                e.name = underscored(&e.name);
            }
            if !e.ext_name.is_empty() && !is_decorated(&e.ext_name) {
                e.ext_name = underscored(&e.ext_name);
            }
        }
        loop {
            self.read();
            if self.token.kind == TokenKind::Identifier && self.token.value.first() == Some(&b'@') {
                if self.token.value == b"@" {
                    // "foo @ 10".
                    self.read();
                    if let Some(v) = llvm_integer(self.token.value, 10, 0xFFFF) {
                        e.ordinal = u16::try_from(v).unwrap_or(0);
                    }
                } else if let Some(v) = llvm_integer(&self.token.value[1..], 10, 0xFFFF) {
                    e.ordinal = u16::try_from(v).unwrap_or(0);
                } else {
                    // "foo \n @bar": the next export.
                    self.unget();
                    self.definition.exports.push(e);
                    return Ok(());
                }
                self.read();
                if self.token.kind == TokenKind::Noname {
                    e.noname = true;
                } else {
                    self.unget();
                }
                continue;
            }
            match self.token.kind {
                TokenKind::Data => e.data = true,
                TokenKind::Constant => e.constant = true,
                TokenKind::Private => e.private = true,
                TokenKind::EqualEqual => {
                    self.read();
                    e.import_name = self.token.value.to_vec();
                }
                _ => {
                    if self.token.kind == TokenKind::ExportAs {
                        self.read();
                        if self.token.kind == TokenKind::Eof {
                            return error("unexpected end of file, EXPORTAS identifier expected");
                        }
                        e.export_as = self.token.value.to_vec();
                    } else {
                        self.unget();
                    }
                    self.definition.exports.push(e);
                    return Ok(());
                }
            }
        }
    }

    /// `HEAPSIZE`'s or `STACKSIZE`'s numbers (LLVM's `parseNumbers`).
    fn parse_numbers(&mut self) -> Result<(u64, u64), LlvmParseError> {
        let reserve = self.read_int()?;
        self.read();
        if self.token.kind != TokenKind::Comma {
            self.unget();
            return Ok((reserve, 0));
        }
        Ok((reserve, self.read_int()?))
    }

    /// `NAME`'s or `LIBRARY`'s name and `BASE` (LLVM's `parseName`).
    fn parse_name(&mut self) -> Result<Vec<u8>, LlvmParseError> {
        self.read();
        if self.token.kind != TokenKind::Identifier {
            self.unget();
            return Ok(Vec::new());
        }
        let name = self.token.value.to_vec();
        self.read();
        if self.token.kind == TokenKind::Base {
            self.read();
            if self.token.kind != TokenKind::Equal {
                return error("'=' expected");
            }
            self.definition.image_base = self.read_int()?;
        } else {
            self.unget();
            self.definition.image_base = 0;
        }
        Ok(name)
    }

    /// `VERSION`'s numbers (LLVM's `parseVersion`).
    fn parse_version(&mut self) -> Result<(), LlvmParseError> {
        self.read();
        if self.token.kind != TokenKind::Identifier {
            return error(alloc::format!(
                "identifier expected, but got {}",
                lossy(self.token.value)
            ));
        }
        let v = self.token.value;
        let (a, b) = match v.iter().position(|&c| c == b'.') {
            Some(d) => (&v[..d], &v[d + 1..]),
            None => (v, &v[v.len()..]),
        };
        let bad = || LlvmParseError(alloc::format!("integer expected, but got {}", lossy(v)));
        let major = llvm_integer(a, 10, u64::from(u32::MAX)).ok_or_else(bad)?;
        let minor = if b.is_empty() {
            0
        } else {
            llvm_integer(b, 10, u64::from(u32::MAX)).ok_or_else(bad)?
        };
        self.definition.version = (
            u32::try_from(major).unwrap_or(0),
            u32::try_from(minor).unwrap_or(0),
        );
        Ok(())
    }
}

/// Reads `text` as `parseCOFFModuleDefinition(text, machine)` does (not
/// MinGW's), with underscores added on x86.
pub fn parse(text: &[u8], machine: Machine) -> Result<LlvmDefinition, LlvmParseError> {
    let mut p = Parser {
        lexer: Lexer { rest: text },
        token: Token {
            kind: TokenKind::Unknown,
            value: b"",
        },
        stack: Vec::new(),
        add_underscores: machine == Machine::I386,
        definition: LlvmDefinition::default(),
    };
    loop {
        p.parse_one()?;
        if p.token.kind == TokenKind::Eof {
            return Ok(p.definition);
        }
    }
}

/// Why `writeImportLibrary` fails: its message.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct LlvmWriteError(pub String);

/// The weak external object LLVM makes to alias `weak` to `symbol`
/// (`__imp_` both, if `imp`), for `machine`: one empty `.drectve`, and
/// `@comp.id`, `@feat.00`, the symbol, and the weak external (searching
/// for an alias), every name of both in the string table.
pub fn weak_external(symbol: &[u8], weak: &[u8], imp: bool, machine: Machine) -> Vec<u8> {
    /// The symbols: `@comp.id`, `@feat.00`, the symbol, the weak
    /// external, and its auxiliary record.
    const SYMBOL_COUNT: u32 = 5;
    /// The symbol's index (the weak external's default).
    const SYMBOL_INDEX: u32 = 2;
    /// A section number of -1 (absolute), as 16 bits.
    const ABSOLUTE: u16 = u16::MAX;
    /// The string table's size field, which comes first.
    const STRING_TABLE_SIZE: usize = 4;
    let prefix: &[u8] = if imp {
        import_names::ADDRESS_PREFIX
    } else {
        b""
    };
    let a = [prefix, symbol].concat();
    let b = [prefix, weak].concat();
    let mut o = Vec::new();
    let p16 = |o: &mut Vec<u8>, v: u16| o.extend_from_slice(&v.to_le_bytes());
    let p32 = |o: &mut Vec<u8>, v: u32| o.extend_from_slice(&v.to_le_bytes());
    // The header: one section, no time stamp, the symbols after its
    // header, no optional header, no characteristics.
    let symbol_table = size_of::<FileHeader>() + size_of::<SectionHeader>();
    p16(&mut o, machine.0);
    p16(&mut o, 1);
    p32(&mut o, 0);
    p32(&mut o, u32::try_from(symbol_table).unwrap_or(0));
    p32(&mut o, SYMBOL_COUNT);
    p16(&mut o, 0);
    p16(&mut o, 0);
    // .drectve: no data, information to remove.
    o.extend_from_slice(b".drectve");
    o.resize(symbol_table - size_of::<u32>(), 0);
    p32(
        &mut o,
        section_characteristics::LNK_INFO | section_characteristics::LNK_REMOVE,
    );
    let symbol_record =
        |o: &mut Vec<u8>, name: [u8; NAME_SIZE], section: u16, class: StorageClass, aux: u8| {
            o.extend_from_slice(&name);
            o.extend_from_slice(&0u32.to_le_bytes());
            o.extend_from_slice(&section.to_le_bytes());
            o.extend_from_slice(&0u16.to_le_bytes());
            o.push(class.0);
            o.push(aux);
        };
    // A long name: four zeros, then its offset in the string table.
    let offset = |off: usize| {
        let mut n = [0u8; NAME_SIZE];
        n[4..].copy_from_slice(&u32::try_from(off).unwrap_or(0).to_le_bytes());
        n
    };
    symbol_record(&mut o, *b"@comp.id", ABSOLUTE, StorageClass::STATIC, 0);
    symbol_record(&mut o, *b"@feat.00", ABSOLUTE, StorageClass::STATIC, 0);
    symbol_record(
        &mut o,
        offset(STRING_TABLE_SIZE),
        0,
        StorageClass::EXTERNAL,
        0,
    );
    let second = STRING_TABLE_SIZE + a.len() + 1;
    symbol_record(&mut o, offset(second), 0, StorageClass::WEAK_EXTERNAL, 1);
    // The weak external's record: its default, and how it is searched for;
    // then padding to a symbol record's size.
    let record = o.len();
    o.extend_from_slice(&SYMBOL_INDEX.to_le_bytes());
    o.extend_from_slice(&weak_search::ALIAS.to_le_bytes());
    o.resize(record + size_of::<RawSymbol>(), 0);
    let len = second + b.len() + 1;
    p32(&mut o, u32::try_from(len).unwrap_or(0));
    o.extend_from_slice(&a);
    o.push(0);
    o.extend_from_slice(&b);
    o.push(0);
    o
}

/// The import library `llvm-lib /def` writes: `writeImportLibrary(dll,
/// exports, machine)`, with an ARM64X library's `native` exports.
/// `insertion` finds where `$$h` goes in a C++ name (see
/// `turbonop_coff::arm64ec::llvm_mangle`; `arm64ec::insertion` is a
/// stand-in).
pub fn members(
    output_file: &[u8],
    exports: &[ShortExport],
    lib_machine: Machine,
    native: &[ShortExport],
    insertion: &dyn Fn(&[u8]) -> Option<usize>,
) -> Result<Members, LlvmWriteError> {
    let ec = matches!(lib_machine, Machine::ARM64EC | Machine::ARM64X);
    let (machine_ec, native_machine) = if ec {
        (Machine::ARM64EC, Machine::ARM64)
    } else {
        (lib_machine, lib_machine)
    };
    let dll = path_filename(output_file).to_vec();
    let stem = path_stem(output_file);
    let descriptors = Descriptors {
        machine: native_machine,
        dll: &dll,
        stem,
        tool: Tool::LlvmLib,
    };
    let mut data: Vec<Vec<u8>> = descriptors.all(Stamp::Time(0)).into();
    for (list, member_machine) in [(exports, machine_ec), (native, native_machine)] {
        add_exports(&mut data, list, member_machine, machine_ec, &dll, insertion)?;
    }
    let listed = (0..crate::descriptors::count(data.len())).collect();
    Ok(Members {
        dll,
        data,
        listed,
        holes: Vec::new(),
        machine: if ec { lib_machine } else { native_machine },
    })
}

/// An import object (LLVM's `createShortImport`).
fn short_import(
    symbol: &[u8],
    ordinal: u16,
    kind: ImportType,
    name_type: ImportNameType,
    export_name: &[u8],
    machine: Machine,
    dll: &[u8],
) -> Vec<u8> {
    let object = ImportObject::new(
        machine,
        kind,
        name_type,
        ordinal,
        symbol,
        dll,
        (!export_name.is_empty()).then_some(export_name),
    );
    object.to_vec().unwrap_or_default()
}

/// The import objects (and weak externals) of `exports` for
/// `member_machine`, after `data` (LLVM's loop in `writeImportLibrary`).
fn add_exports(
    data: &mut Vec<Vec<u8>>,
    exports: &[ShortExport],
    member_machine: Machine,
    library_machine: Machine,
    dll: &[u8],
    insertion: &dyn Fn(&[u8]) -> Option<usize>,
) -> Result<(), LlvmWriteError> {
    let ec = matches!(member_machine, Machine::ARM64EC | Machine::ARM64X);
    let mut regular: alloc::collections::BTreeMap<Vec<u8>, Vec<u8>> =
        alloc::collections::BTreeMap::new();
    let mut renames: Vec<(Vec<u8>, ImportType, &ShortExport)> = Vec::new();
    for e in exports {
        if e.private {
            continue;
        }
        let mut kind = ImportType::Code;
        if e.data {
            kind = ImportType::Data;
        }
        if e.constant {
            kind = ImportType::Const;
        }
        let symbol_name = &e.name;
        let mut name: Vec<u8> = if e.ext_name.is_empty() {
            symbol_name.clone()
        } else {
            replace(symbol_name, &e.name, &e.ext_name)?
        };
        let mut export_name: Vec<u8> = Vec::new();
        let mut name_type;
        if e.noname {
            name_type = ImportNameType::Ordinal;
        } else if !e.export_as.is_empty() {
            name_type = ImportNameType::ExportAs;
            export_name.clone_from(&e.export_as);
        } else if !e.import_name.is_empty() {
            if library_machine == Machine::I386
                && exported_by(&name, ImportNameType::Undecorate) == &e.import_name[..]
            {
                name_type = ImportNameType::Undecorate;
            } else if library_machine == Machine::I386
                && exported_by(&name, ImportNameType::NoPrefix) == &e.import_name[..]
            {
                name_type = ImportNameType::NoPrefix;
            } else if ec {
                name_type = ImportNameType::ExportAs;
                export_name.clone_from(&e.import_name);
            } else if name == e.import_name {
                name_type = ImportNameType::Name;
            } else {
                renames.push((name, kind, e));
                continue;
            }
        } else {
            // getNameType(SymbolName, E.Name): the same name.
            name_type = if symbol_name.first() == Some(&b'_') && symbol_name.contains(&b'@') {
                ImportNameType::Name
            } else if member_machine == Machine::I386 && symbol_name.first() == Some(&b'_') {
                ImportNameType::NoPrefix
            } else {
                ImportNameType::Name
            };
        }
        if kind == ImportType::Code && ec {
            if let Some(mangled) = arm64ec::llvm_mangle(&name, insertion) {
                if !e.noname && export_name.is_empty() {
                    name_type = ImportNameType::ExportAs;
                    export_name = core::mem::take(&mut name);
                }
                name = mangled;
            } else if !e.noname && export_name.is_empty() {
                let Some(plain) = arm64ec::llvm_demangle(&name) else {
                    return Err(LlvmWriteError(alloc::format!(
                        "Invalid ARM64EC function name '{}'",
                        lossy(&name)
                    )));
                };
                name_type = ImportNameType::ExportAs;
                export_name = plain;
            }
        }
        regular.insert(exported_by(&name, name_type).to_vec(), name.clone());
        data.push(short_import(
            &name,
            e.ordinal,
            kind,
            name_type,
            &export_name,
            member_machine,
            dll,
        ));
    }
    for (name, kind, e) in renames {
        match regular.get(&e.import_name) {
            Some(symbol) => {
                if kind == ImportType::Code {
                    data.push(weak_external(symbol, &name, false, member_machine));
                }
                data.push(weak_external(symbol, &name, true, member_machine));
            }
            None => data.push(short_import(
                &name,
                e.ordinal,
                kind,
                ImportNameType::ExportAs,
                &e.import_name,
                member_machine,
                dll,
            )),
        }
    }
    Ok(())
}

/// LLVM's `replace(S, From, To)`: `From`'s first place in `S` replaced by
/// `To` (retrying without a leading `_` on both).
fn replace(s: &[u8], from: &[u8], to: &[u8]) -> Result<Vec<u8>, LlvmWriteError> {
    let find = |h: &[u8], n: &[u8]| {
        if n.is_empty() {
            Some(0)
        } else {
            h.windows(n.len()).position(|w| w == n)
        }
    };
    let (mut from, mut to) = (from, to);
    let mut pos = find(s, from);
    if pos.is_none() && from.first() == Some(&b'_') && to.first() == Some(&b'_') {
        from = &from[1..];
        to = &to[1..];
        pos = find(s, from);
    }
    let Some(p) = pos else {
        return Err(LlvmWriteError(alloc::format!(
            "{}: replacing '{}' with '{}' failed",
            lossy(s),
            lossy(from),
            lossy(to)
        )));
    };
    Ok([&s[..p], to, &s[p + from.len()..]].concat())
}

#[cfg(test)]
#[path = "llvm_tests.rs"]
mod tests;

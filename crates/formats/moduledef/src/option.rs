//! `/EXPORT:` specifications, on `lib.exe`'s command line and in objects'
//! `.drectve` sections, as `lib.exe` 14.52 reads them (measured case by
//! case):
//!
//! `name[=internal][,@ordinal[,NONAME]][,DATA][,PRIVATE][,EXPORTAS,name]`
//!
//! - The name runs to the first `=` (it may hold spaces, and be empty); the
//!   internal name is the rest, `=` included (`A=B=C`'s is `B=C`). An
//!   empty internal name (`A=`) is kept, with a warning (LNK4051).
//! - The fields are separated by commas, in that order, keywords in any
//!   case (`CONSTANT` is not one): anything else, or out of order, is
//!   fatal (LNK1161, "malformed export").
//! - `@ordinal`: read as a `.def` file's (white space before it, what
//!   follows its digits ignored: `@5NONAME` is 5; its low 32 bits from 1
//!   to 65535), else LNK1119, naming what follows the `@`.
//! - An empty field ends the specification, and what follows is ignored
//!   (`A,,DATA` is code); a specification that ends with a comma is
//!   warned of (LNK4051, "/EXPORT has a comma too many").

use crate::{Export, ExportKind, ExportPart};

/// Why an `/EXPORT` specification can't be read.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum OptionError<'a> {
    /// LNK1161: "malformed export".
    Invalid,
    /// LNK1119: "not an export ordinal: '...'", with what follows the `@`.
    InvalidOrdinal(&'a [u8]),
}

/// An export specification read: the export, and whether it gets LNK4051.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct ExportOption<'a> {
    /// The export (its `line` is 0).
    pub export: Export<'a>,
    /// Whether `lib.exe` warns of an extra delimiter (LNK4051).
    pub extra_delimiter: bool,
}

/// Reads an `/EXPORT:` specification (what follows the `:`).
pub fn parse_export_option(spec: &[u8]) -> Result<ExportOption<'_>, OptionError<'_>> {
    let mut fields = spec.split(|&b| b == b',');
    let head = fields.next().unwrap_or_default();
    let (name, internal) = match head.iter().position(|&b| b == b'=') {
        Some(at) => (&head[..at], Some(&head[at + 1..])),
        None => (head, None),
    };
    let mut export = Export {
        name,
        internal,
        ordinal: None,
        noname: false,
        kind: ExportKind::Code,
        private: false,
        export_as: None,
        line: 0,
    };
    let mut extra_delimiter = spec.last() == Some(&b',') || internal == Some(&[][..]);
    let mut part = ExportPart::Name;
    while let Some(field) = fields.next() {
        if field.is_empty() {
            break;
        }
        let is = |keyword: &[u8]| field.eq_ignore_ascii_case(keyword);
        if let Some(text) = field.strip_prefix(b"@") {
            if part > ExportPart::Name {
                return Err(OptionError::Invalid);
            }
            let ordinal = crate::export_ordinal(text).ok_or(OptionError::InvalidOrdinal(text))?;
            export.ordinal = Some(ordinal);
            part = ExportPart::Ordinal;
        } else if is(b"NONAME") {
            if part != ExportPart::Ordinal {
                return Err(OptionError::Invalid);
            }
            export.noname = true;
            part = ExportPart::NoName;
        } else if is(b"DATA") {
            if part > ExportPart::NoName {
                return Err(OptionError::Invalid);
            }
            export.kind = ExportKind::Data;
            part = ExportPart::Kind;
        } else if is(b"PRIVATE") {
            if part > ExportPart::Kind {
                return Err(OptionError::Invalid);
            }
            export.private = true;
            part = ExportPart::Last;
        } else if is(b"EXPORTAS") {
            let Some(to) = fields.next().filter(|t| !t.is_empty()) else {
                return Err(OptionError::Invalid);
            };
            export.export_as = Some(to);
            if fields.next().is_some_and(|field| !field.is_empty()) {
                return Err(OptionError::Invalid);
            }
            extra_delimiter = spec.last() == Some(&b',');
            break;
        } else {
            return Err(OptionError::Invalid);
        }
    }
    Ok(ExportOption {
        export,
        extra_delimiter,
    })
}

/// The export option's name, after its `/` or `-`.
const EXPORT_OPTION: &[u8] = b"EXPORT:";

/// The `/EXPORT:` (or `-EXPORT:`, in any case) specifications of a
/// `.drectve` section, in order: its words are separated by spaces, and a
/// quoted part may hold them (the quotes are dropped).
pub fn drectve_exports(drectve: &[u8]) -> alloc::vec::Vec<alloc::vec::Vec<u8>> {
    let mut out = alloc::vec::Vec::new();
    let mut word = alloc::vec::Vec::new();
    let mut quoted = false;
    let mut words = alloc::vec::Vec::new();
    for &b in drectve {
        match b {
            b'"' => quoted = !quoted,
            b' ' | b'\t' | b'\r' | b'\n' | 0 if !quoted => {
                if !word.is_empty() {
                    words.push(core::mem::take(&mut word));
                }
            }
            _ => word.push(b),
        }
    }
    if !word.is_empty() {
        words.push(word);
    }
    for w in words {
        if let [b'/' | b'-', rest @ ..] = &w[..]
            && let Some((option, value)) = rest.split_at_checked(EXPORT_OPTION.len())
            && option.eq_ignore_ascii_case(EXPORT_OPTION)
            && !value.is_empty()
        {
            out.push(value.to_vec());
        }
    }
    out
}

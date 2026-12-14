//! An export as it's asked for: `/EXPORT`'s, or a `.def` file's.

use crate::diagnostic::{Code, Diagnostic};

/// One `/EXPORT` (or a `.def` file's export).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Export {
    /// The name the DLL exports it by.
    pub name: String,
    /// The symbol it is (`/EXPORT:name=internal`), if not `name`.
    pub internal: Option<String>,
    /// `@ordinal`.
    pub ordinal: Option<u16>,
    /// `NONAME`: by ordinal only.
    pub noname: bool,
    /// `DATA`.
    pub data: bool,
    /// A `.def` file's `CONSTANT` (obsolete: LNK4087): imported as a
    /// constant (`IMPORT_OBJECT_CONST`), its name and `__imp_` both.
    pub constant: bool,
    /// `PRIVATE`: not in the import library.
    pub private: bool,
    /// `EXPORTAS`, the name it is exported as (ARM64EC, and since 17.x
    /// any machine).
    pub export_as: Option<String>,
    /// The symbol it was found as, once the symbols are resolved, where
    /// that isn't the name given (x86's `_f` for `f`; an undecorated
    /// name's match, `_f@4`, `?f@@YAXXZ`: see
    /// [`crate::exports::target`]); a forwarder's, what its target was
    /// found as, whose decoration its own name takes.
    pub symbol: Option<String>,
    /// Whether its names are symbols' (an x86 object's directive's, as the
    /// compiler writes them, `/EXPORT:_f`, `/EXPORT:_g@4`): looked up as
    /// they are, with no undecorated match, and imported as named (an
    /// undecorated C name, `_f`, by no prefix: exported as `f`).
    pub as_symbol: bool,
}

impl Export {
    /// Parses `/EXPORT`'s value; see [`Export::parse_spec`].
    pub fn parse(v: &str) -> Result<Export, String> {
        Export::parse_spec(v).map_err(|e| format!("/EXPORT:{v}: {}", e.message))
    }

    /// Whether link.exe warns LNK4051 "/EXPORT has a
    /// comma too many" for `/EXPORT`'s value `v` (before any error in it).
    /// Inferred from probes of link.exe 14.52: one or two trailing empty
    /// fields and no empty field before them (`f,`, `f,DATA,,`; not
    /// `f,,,`, `f,,DATA,`), or a value ending in `=`.
    pub fn extra_delimiter(v: &str) -> bool {
        let fields: Vec<&str> = v.split(',').skip(1).collect();
        let trailing = fields.iter().rev().take_while(|f| f.is_empty()).count();
        let inner_empty = fields[..fields.len() - trailing]
            .iter()
            .any(|f| f.is_empty());
        v.ends_with('=') || ((1..=2).contains(&trailing) && !inner_empty)
    }

    /// Parses `/EXPORT`'s value as link.exe 14.52 does:
    /// `name[=internal][,@ordinal[,NONAME]][,DATA][,PRIVATE | ,EXPORTAS,name]`,
    /// the words in that order (any case), each at most once, nothing after
    /// `PRIVATE` or `EXPORTAS`'s name; empty fields are skipped. Or
    /// link.exe's fatal error: LNK1161 "malformed export", or
    /// LNK1119 for an ordinal outside
    /// 1..=65535 (read as decimal digits, as many as there are, in 32 bits
    /// that wrap: `@3x` is 3, `@4294967299` is 3).
    pub fn parse_spec(v: &str) -> Result<Export, Diagnostic> {
        let invalid = || Diagnostic::error(Code::BAD_EXPORT, "malformed export");
        let mut fields = v.split(',');
        let head = fields.next().unwrap_or_default();
        let (name, internal) = match head.split_once('=') {
            // `=` inside a quoted C++ name never occurs; `name==x` names
            // `name` exported as `=x`, which link.exe also reads so.
            Some((n, i)) => (n, Some(i.to_owned())),
            None => (head, None),
        };
        if head.is_empty() {
            return Err(invalid());
        }
        let mut e = Export {
            name: name.to_owned(),
            internal,
            ordinal: None,
            noname: false,
            data: false,
            constant: false,
            private: false,
            export_as: None,
            symbol: None,
            as_symbol: false,
        };
        // How far along the order the words given so far are: 1 after
        // `@ordinal`, 2 `NONAME`, 3 `DATA`, 4 `PRIVATE` or `EXPORTAS`.
        let mut at = 0;
        let mut words = fields.filter(|f| !f.is_empty());
        while let Some(w) = words.next() {
            if let Some(o) = w.strip_prefix('@') {
                if at >= 1 {
                    return Err(invalid());
                }
                let n = o.bytes().take_while(u8::is_ascii_digit).fold(0u32, |n, d| {
                    n.wrapping_mul(10).wrapping_add(u32::from(d - b'0'))
                });
                e.ordinal = Some(u16::try_from(n).ok().filter(|&n| n != 0).ok_or_else(|| {
                    Diagnostic::error(Code::BAD_ORDINAL, format!("not an export ordinal: '{o}'"))
                })?);
                at = 1;
                continue;
            }
            at = match (w.to_ascii_lowercase().as_str(), at) {
                ("noname", 1) => {
                    e.noname = true;
                    2
                }
                ("data", 0..=2) => {
                    e.data = true;
                    3
                }
                ("private", 0..=3) => {
                    e.private = true;
                    4
                }
                ("exportas", 0..=3) => {
                    e.export_as = Some(words.next().ok_or_else(invalid)?.to_owned());
                    4
                }
                _ => return Err(invalid()),
            };
        }
        Ok(e)
    }
}

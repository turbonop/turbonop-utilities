//! Sections the user declares (`--sections`): names of sections turbonop-lib
//! has no rule for, each told what its contents are to a linker, so that a
//! member holding one can still fold.
//!
//! A declaration is a pattern and a kind, written `<pattern>:<kind>`, and a
//! list of them is separated by commas:
//!
//! ```text
//! .myinit$*:initializers,.mydata:data
//! ```
//!
//! - **Patterns** are a section's exact name, or the start of names
//!   followed by `*` (`.myinit$*` is every name that starts `.myinit$`:
//!   `.myinit$a`, `.myinit$m`, `.myinit$z`). Names are compared byte for
//!   byte, case and all, as the linkers compare them; a COFF section's
//!   long name (`/123`, in the string table) is compared by the name it
//!   stands for. A `*` anywhere but at the end, and an empty pattern, are
//!   errors, as is a pattern holding a comma.
//! - **Kinds** ([`SectionKind`]): `data`, contents the linker only
//!   concatenates; `initializers`, entries of a table that runs, whose
//!   order matters, as the C runtime's `.CRT$XC*` are.
//!
//! Declarations apply only to names turbonop-lib has no rule for (its own
//! rules win: `.text*:data` changes nothing), and when several match a
//! name, the last one given decides.

use std::fmt;

/// What a declared section's contents are to a linker.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum SectionKind {
    /// Data the linker only concatenates (and keeps or discards with what
    /// refers to it). Outside a COMDAT it stays in its member, as all such
    /// data does; in a COMDAT it is part of its unit, and moves with it.
    Data,
    /// Entries of a table that runs (initializers, terminators,
    /// registrations), in the order the linker lays the sections out, as
    /// `.CRT$X*`'s: outside a COMDAT, loading the member runs them (the
    /// member has side effects); in a COMDAT, the unit stays, since moved
    /// into a synthesized member its entry would take that member's place
    /// in the order.
    Initializers,
}

impl SectionKind {
    /// The kind's name in a declaration.
    pub fn name(self) -> &'static str {
        match self {
            SectionKind::Data => "data",
            SectionKind::Initializers => "initializers",
        }
    }
}

/// One declaration: a pattern and its kind.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct SectionDeclaration {
    /// The name, or (with `prefix`) the start of the names it declares.
    pub name: Vec<u8>,
    /// Whether every name that starts with `name` is declared (written
    /// with a `*` after it).
    pub prefix: bool,
    pub kind: SectionKind,
}

impl SectionDeclaration {
    /// Whether the declaration's pattern matches `name`.
    pub fn matches(&self, name: &[u8]) -> bool {
        if self.prefix {
            name.starts_with(&self.name)
        } else {
            name == self.name.as_slice()
        }
    }
}

impl fmt::Display for SectionDeclaration {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{}{}:{}",
            String::from_utf8_lossy(&self.name),
            if self.prefix { "*" } else { "" },
            self.kind.name()
        )
    }
}

/// Reads declarations: `<pattern>:<kind>`, separated by commas (see the
/// module's documentation). The kind may be in any case; the pattern is
/// taken as written.
pub fn parse(text: &str) -> Result<Vec<SectionDeclaration>, String> {
    let mut out = Vec::new();
    for item in text.split(',') {
        let (pattern, kind) = item
            .rsplit_once(':')
            .ok_or_else(|| format!("{item}: not <pattern>:<kind>"))?;
        let kind = match kind.to_ascii_lowercase().as_str() {
            "data" => SectionKind::Data,
            "initializers" => SectionKind::Initializers,
            _ => {
                return Err(format!(
                    "{item}: {kind} is not a kind of section (data, initializers)"
                ));
            }
        };
        let (name, prefix) = match pattern.strip_suffix('*') {
            Some(start) => (start, true),
            None => (pattern, false),
        };
        if name.is_empty() {
            return Err(format!("{item}: an empty pattern"));
        }
        if name.contains('*') {
            return Err(format!("{item}: a * is allowed only at the pattern's end"));
        }
        out.push(SectionDeclaration {
            name: name.as_bytes().to_vec(),
            prefix,
            kind,
        });
    }
    Ok(out)
}

/// The declarations in force: what [`Options`](crate::Options) and the
/// self-check take (borrowed, so they copy as the options do).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Sections<'a> {
    declarations: &'a [SectionDeclaration],
}

impl<'a> Sections<'a> {
    /// No declarations (the default): every section turbonop-lib has no rule
    /// for keeps its member from folding.
    pub const NONE: Sections<'static> = Sections { declarations: &[] };

    pub fn new(declarations: &'a [SectionDeclaration]) -> Self {
        Sections { declarations }
    }

    /// The declarations, in the order given.
    pub fn declarations(&self) -> &'a [SectionDeclaration] {
        self.declarations
    }

    pub fn is_empty(&self) -> bool {
        self.declarations.is_empty()
    }

    /// The kind declared for `name`: the last declaration that matches it.
    /// (Whether turbonop-lib has its own rule for the name is the caller's to
    /// ask first.)
    pub fn kind(&self, name: &[u8]) -> Option<SectionKind> {
        self.declarations
            .iter()
            .rev()
            .find(|d| d.matches(name))
            .map(|d| d.kind)
    }
}

#[cfg(test)]
#[path = "sections_tests.rs"]
mod tests;

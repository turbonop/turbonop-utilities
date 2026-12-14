//! GCC's LTO symbol tables: a GCC LTO object's (slim or fat)
//! `.gnu.lto_.symtab.<id>` sections, the symbols of the intermediate code
//! it carries, which GNU `ar` indexes in place of `.symtab`'s.
//!
//! Each table is a list of entries (docs/clean-room/ar-format.md, F36a,
//! measured with gcc 15.2): the symbol's name and its comdat's name (each
//! NUL-terminated; the comdat's empty outside one), a kind byte (0 a
//! definition, 1 a weak definition, 2 undefined, 3 weakly undefined, 4
//! common), a visibility byte, an 8-byte little-endian size (a common
//! symbol's; 0 otherwise), and a 4-byte slot. Statics have no entry.

use alloc::vec::Vec;

use turbonop_core::{Error, ErrorKind, Result};
use turbonop_object::{Binding, Definition, ObjectSymbol, SymbolKind};

/// The prefix of an LTO symbol table section's name.
pub const SYMTAB_PREFIX: &[u8] = b".gnu.lto_.symtab";

/// Whether a section named `name` is an LTO symbol table.
pub fn is_symtab(name: &[u8]) -> bool {
    name.starts_with(SYMTAB_PREFIX)
}

/// The symbols of the LTO symbol tables among `sections` (each one's name
/// and contents), in order, as the object view has them (indexed from 0
/// across the tables); `None` without a table.
///
/// # Errors
///
/// If a table ends inside an entry.
pub fn symbols<'data>(
    sections: impl Iterator<Item = (&'data [u8], &'data [u8])>,
) -> Option<Result<Vec<ObjectSymbol<'data>>>> {
    let mut out = Vec::new();
    let mut found = false;
    for (name, data) in sections {
        if !is_symtab(name) {
            continue;
        }
        found = true;
        if let Err(e) = table(data, &mut out) {
            return Some(Err(e));
        }
    }
    found.then_some(Ok(out))
}

/// One table's entries, appended to `out`.
fn table<'data>(mut d: &'data [u8], out: &mut Vec<ObjectSymbol<'data>>) -> Result<()> {
    let start = d.len();
    let bad = |rest: &[u8]| {
        Error::new(
            ErrorKind::Truncated,
            (start - rest.len()) as u64,
            "GCC LTO symbol table",
        )
    };
    while !d.is_empty() {
        let n = turbonop_core::find_nul(d).ok_or_else(|| bad(d))?;
        let name = &d[..n];
        d = &d[n + 1..];
        let c = turbonop_core::find_nul(d).ok_or_else(|| bad(d))?;
        d = &d[c + 1..];
        let Some((fixed, rest)) = d.split_first_chunk::<14>() else {
            return Err(bad(d));
        };
        d = rest;
        let size = u64::from_le_bytes([
            fixed[2], fixed[3], fixed[4], fixed[5], fixed[6], fixed[7], fixed[8], fixed[9],
        ]);
        let (binding, definition) = match fixed[0] {
            0 => (Binding::Global, Definition::Intermediate),
            1 => (Binding::Weak, Definition::Intermediate),
            3 => (Binding::Weak, Definition::Undefined),
            4 => (Binding::Global, Definition::Common { size, alignment: 0 }),
            // (2, and kinds not measured: undefined, as far as this view
            // tells.)
            _ => (Binding::Global, Definition::Undefined),
        };
        out.push(ObjectSymbol {
            index: out.len(),
            name,
            binding,
            definition,
            kind: SymbolKind::Other,
            value: 0,
            size,
            // (Its visibility byte, whose values weren't measured, isn't
            // read.)
            hidden: false,
            weak_external: None,
            format_specific: false,
        });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(out: &mut Vec<u8>, name: &[u8], comdat: &[u8], kind: u8, size: u64) {
        out.extend_from_slice(name);
        out.push(0);
        out.extend_from_slice(comdat);
        out.push(0);
        out.push(kind);
        out.push(0);
        out.extend_from_slice(&size.to_le_bytes());
        out.extend_from_slice(&7u32.to_le_bytes());
    }

    #[test]
    fn kinds() {
        let mut t = Vec::new();
        entry(&mut t, b"f", b"", 0, 0);
        entry(&mut t, b"w", b"w", 1, 0);
        entry(&mut t, b"u", b"", 2, 0);
        entry(&mut t, b"wu", b"", 3, 0);
        entry(&mut t, b"c", b"", 4, 16);
        let s = symbols(
            [
                (&b".text"[..], &b"x"[..]),
                (&b".gnu.lto_.symtab.1"[..], &t[..]),
            ]
            .into_iter(),
        )
        .unwrap()
        .unwrap();
        let got: Vec<_> = s
            .iter()
            .map(|s| (s.name, s.binding, s.definition))
            .collect();
        assert_eq!(
            got,
            [
                (&b"f"[..], Binding::Global, Definition::Intermediate),
                (b"w", Binding::Weak, Definition::Intermediate),
                (b"u", Binding::Global, Definition::Undefined),
                (b"wu", Binding::Weak, Definition::Undefined),
                (
                    b"c",
                    Binding::Global,
                    Definition::Common {
                        size: 16,
                        alignment: 0
                    }
                ),
            ]
        );
        assert!(symbols([(&b".text"[..], &b""[..])].into_iter()).is_none());
        assert!(
            symbols([(&b".gnu.lto_.symtab.1"[..], &t[..t.len() - 1])].into_iter())
                .unwrap()
                .is_err()
        );
    }
}

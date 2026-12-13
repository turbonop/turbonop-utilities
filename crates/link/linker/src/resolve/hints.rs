//! link.exe's hint after an unresolved symbol's lines: the symbols that are
//! defined under the same undecorated name, which the reference may mean
//! (a C function called as a C++ one, another overload, another calling
//! convention).

use super::{LinkError, Linker, shown_symbol, undecorated};
use turbonop_hash::Map;

/// The hints for a link's unresolved symbols.
#[derive(Default)]
pub(super) struct Hints<'a> {
    x86: bool,
    /// Each undecorated name that an unresolved symbol has, with the
    /// symbols defined that have it too, as shown, by name.
    defined: Map<&'a [u8], Vec<String>>,
}

impl<'a> Hints<'a> {
    /// The hints for `unresolved`.
    pub(super) fn of(l: &Linker, unresolved: impl Iterator<Item = &'a [u8]>) -> Hints<'a> {
        let x86 = l.config.target_machine().is_x86();
        let mut defined: Map<&[u8], Vec<String>> = unresolved
            .filter_map(|symbol| Some((hinted_name(symbol, x86)?, Vec::new())))
            .collect();
        if !defined.is_empty() {
            for found in l.definitions(|symbol| defined.contains_key(undecorated(symbol, x86))) {
                if let Some(symbols) = defined.get_mut(undecorated(found.symbol, x86)) {
                    symbols.push(shown_symbol(&String::from_utf8_lossy(found.symbol)));
                }
            }
        }
        Hints { x86, defined }
    }

    /// The lines to say after those about `symbol`, unresolved: none if
    /// nothing like it is defined.
    pub(super) fn lines(&self, symbol: &[u8]) -> Vec<LinkError> {
        let defined = hinted_name(symbol, self.x86)
            .and_then(|name| self.defined.get(name))
            .map_or(&[][..], Vec::as_slice);
        if defined.is_empty() {
            return Vec::new();
        }
        let title = "  Hint on symbols that are defined and could potentially match:";
        std::iter::once(title.to_owned())
            .chain(defined.iter().map(|symbol| format!("    {symbol}")))
            .map(LinkError::note)
            .collect()
    }
}

/// The undecorated name an unresolved symbol is looked up by for its hint.
/// None for a special C++ name (a constructor, an operator, a template's:
/// `??0X@@QEAA@XZ`); nor for what doesn't start as the machine's names do:
/// x64's `@f@4`, x86's `f@@4` (`__vectorcall`).
fn hinted_name(symbol: &[u8], x86: bool) -> Option<&[u8]> {
    let looked_up = match symbol.first()? {
        b'?' => symbol.get(1) != Some(&b'?'),
        b'@' => x86,
        b'_' => true,
        _ => !x86,
    };
    let name = undecorated(symbol, x86);
    (looked_up && !name.is_empty()).then_some(name)
}

#[cfg(test)]
mod tests {
    use super::hinted_name;

    #[test]
    fn a_symbol_is_hinted_at_by_its_undecorated_name() {
        let name = |symbol: &'static str, x86| {
            hinted_name(symbol.as_bytes(), x86).map(|n| std::str::from_utf8(n).unwrap())
        };
        for x86 in [false, true] {
            assert_eq!(name("?f@N@@YAHXZ", x86), Some("f"));
            assert_eq!(name("??0X@@QEAA@XZ", x86), None);
            assert_eq!(name("??$f@H@@YAHH@Z", x86), None);
        }
        assert_eq!(name("f", false), Some("f"));
        assert_eq!(name("f@@8", false), Some("f"));
        assert_eq!(name("f@8", false), Some("f"));
        assert_eq!(name("@f@4", false), None);
        assert_eq!(name("_f", false), Some("_f"));
        assert_eq!(name("_f", true), Some("f"));
        assert_eq!(name("_f@4", true), Some("f"));
        assert_eq!(name("@f@4", true), Some("f"));
        assert_eq!(name("f@@8", true), None);
    }
}

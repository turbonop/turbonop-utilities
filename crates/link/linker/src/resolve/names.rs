//! Symbols' names as they're matched and shown.

/// A symbol's undecorated name, as link.exe matches a name given without
/// decoration (`/ENTRY`, an export): one leading `_` (x86's only), `@` or
/// `?` dropped, then everything from the next `@` (`_f@8`, `@f@8`, `?f@@YAXXZ`
/// and `f@4` are all `f`).
pub fn undecorated(name: &[u8], x86: bool) -> &[u8] {
    let rest = match name.first() {
        Some(b'@' | b'?') => &name[1..],
        Some(b'_') if x86 => &name[1..],
        _ => name,
    };
    rest.split(|&b| b == b'@').next().unwrap_or(rest)
}

/// A symbol as link.exe's messages name it: a C++ (Microsoft-decorated)
/// name as undname shows it (without `__ptr64`), quoted, then as decorated (`"int __cdecl
/// f(int)" (?f@@YAHH@Z)`), one imported with `__declspec(dllimport)`
/// before it; any other as it is.
pub fn shown_symbol(name: &str) -> String {
    let prefix = turbonop_coff::import_names::ADDRESS_PREFIX;
    let imported = (name.as_bytes().starts_with(prefix))
        .then(|| name.get(prefix.len()..))
        .flatten();
    let (import, decorated) = match imported {
        Some(imported) => ("__declspec(dllimport) ", imported),
        None => ("", name),
    };
    if decorated.starts_with('?') {
        thread_local! {
            static DEMANGLER: std::cell::RefCell<turbonop_demangle::Demangler> =
                std::cell::RefCell::new(turbonop_demangle::Demangler::new());
        }
        if let Some(d) = DEMANGLER.with(|d| {
            d.borrow_mut()
                .demangle(decorated, turbonop_demangle::msvc::flags::NO_PTR64)
        }) {
            return format!("\"{import}{d}\" ({name})");
        }
    }
    name.to_owned()
}

/// Which of the symbols `found` whose undecorated name a name given
/// without decoration is ([`undecorated`]) that name is, as link.exe 14.52
/// chooses (measured): the one that isn't a C++ name (`_f`, `_f@4`, `@f@4`,
/// `f@@4`; not `?f@@YAHH@Z`), or, with none of those, the one C++ name.
/// `exact`, x86's symbol of the name as given (`_f` for `f`), found
/// already: it, unless another that isn't a C++ name is found too (`_f`
/// and `@f@4` are ambiguous on x86; x64's exact match is taken before
/// this is asked).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UndecoratedMatch {
    /// `found[i]`.
    One(usize),
    /// `exact`.
    Exact,
    /// Nothing.
    None,
    /// More than one (LNK4022).
    Several,
}

/// See [`UndecoratedMatch`].
pub fn undecorated_match(found: &[&[u8]], exact: Option<&[u8]>) -> UndecoratedMatch {
    let is_cpp = |symbol: &[u8]| symbol.first() == Some(&b'?');
    let mut c_names = (found.iter().enumerate())
        .filter(|&(_, s)| !is_cpp(s) && Some(*s) != exact)
        .map(|(i, _)| i);
    match (exact, c_names.next(), c_names.next()) {
        (Some(_), None, _) => UndecoratedMatch::Exact,
        (Some(_), Some(_), _) | (None, Some(_), Some(_)) => UndecoratedMatch::Several,
        (None, Some(i), None) => UndecoratedMatch::One(i),
        (None, None, _) => match found {
            [] => UndecoratedMatch::None,
            [_] => UndecoratedMatch::One(0),
            _ => UndecoratedMatch::Several,
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// As link.exe 14.52 chooses (measured): a name that isn't C++'s
    /// before the C++ names; x86's `_f` for `f` only if no other is.
    #[test]
    fn undecorated_matches() {
        use UndecoratedMatch::{Exact, None, One, Several};
        let cases: [(&[&str], Option<&str>, UndecoratedMatch); 13] = [
            (&[], Option::None, None),
            (&["?f@@YAHH@Z"], Option::None, One(0)),
            (&["?f@@YAHH@Z", "?f@@YAHXZ"], Option::None, Several),
            (&["?f@@YAHH@Z", "@f@4"], Option::None, One(1)),
            (&["?f@@YAHH@Z", "?f@@YAHXZ", "@f@4"], Option::None, One(2)),
            (&["_f@4", "@f@4"], Option::None, Several),
            (&["?f@@YAHH@Z", "f@@4"], Option::None, One(1)),
            (&["_f"], Some("_f"), Exact),
            (&["?f@@YAHH@Z", "?f@@YAHXZ", "_f"], Some("_f"), Exact),
            (&["?f@@YAHH@Z"], Some("_f"), Exact),
            (&["@f@4", "_f"], Some("_f"), Several),
            (&["_f", "_f@4"], Some("_f"), Several),
            (&["_f", "f@@4"], Some("_f"), Several),
        ];
        for (found, exact, want) in cases {
            let found: Vec<&[u8]> = found.iter().map(|s| s.as_bytes()).collect();
            let exact = exact.map(str::as_bytes);
            assert_eq!(undecorated_match(&found, exact), want, "{found:?}");
        }
    }
}

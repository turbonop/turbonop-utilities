//! Types' names: mangled, and as others' names hold them.

use turbonop_debuginfo::TypeSpelling;
use turbonop_debuginfo::layout::Layout;

/// A type's mangled (decorated) name: its PDB's unique name, or for one
/// from DWARF (which has none for C++ types), its Itanium name where it can
/// be made exactly (see [`itanium`]). A Rust type's: its name as rustc
/// spells it in a PDB, if that differs.
pub(super) fn mangled(l: &Layout) -> Option<String> {
    if l.spelling == TypeSpelling::Rust {
        return l.recorded.clone();
    }
    if l.key != l.name {
        return Some(l.key.clone());
    }
    itanium(&l.name)
}

/// A C++ type's Itanium mangled name, as a typeinfo name spells it
/// (`N3foo3barE`), for names of identifiers (nested, `std::` first) with
/// template arguments that are built-in types; `None` for any other (one
/// whose mangling would need substitutions, say), rather than a wrong one.
fn itanium(name: &str) -> Option<String> {
    fn builtin(t: &str) -> Option<&'static str> {
        Some(match t {
            "void" => "v",
            "bool" => "b",
            "char" => "c",
            "signed char" => "a",
            "unsigned char" => "h",
            "short" => "s",
            "unsigned short" => "t",
            "int" => "i",
            "unsigned int" => "j",
            "long" => "l",
            "unsigned long" => "m",
            "long long" => "x",
            "unsigned long long" => "y",
            "float" => "f",
            "double" => "d",
            "long double" => "e",
            "wchar_t" => "w",
            "char8_t" => "Du",
            "char16_t" => "Ds",
            "char32_t" => "Di",
            _ => return None,
        })
    }
    fn ident(s: &str) -> bool {
        !s.is_empty()
            && !s.as_bytes()[0].is_ascii_digit()
            && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
    }
    // The components, split at `::` outside template arguments.
    let mut parts: Vec<&str> = Vec::new();
    let (mut depth, mut start) = (0i32, 0usize);
    let bytes = name.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'<' => depth += 1,
            b'>' => depth -= 1,
            b':' if depth == 0 && bytes.get(i + 1) == Some(&b':') => {
                parts.push(&name[start..i]);
                i += 2;
                start = i;
                continue;
            }
            _ => {}
        }
        i += 1;
    }
    parts.push(&name[start..]);
    let mut out = String::new();
    let std = parts.first() == Some(&"std") && parts.len() > 1;
    let names = if std { &parts[1..] } else { &parts[..] };
    let mut encoded: Vec<String> = Vec::new();
    for p in names {
        let (id, args) = match p.find('<') {
            Some(at) => {
                let inner = p[at + 1..].strip_suffix('>')?.trim();
                (&p[..at], Some(inner))
            }
            None => (*p, None),
        };
        if !ident(id) {
            return None;
        }
        let mut e = format!("{}{id}", id.len());
        if let Some(inner) = args {
            e.push('I');
            for a in inner.split(',') {
                e.push_str(builtin(a.trim())?);
            }
            e.push('E');
        }
        encoded.push(e);
    }
    // (A repeated component would be a substitution.)
    for (k, e) in encoded.iter().enumerate() {
        if encoded[..k].contains(e) {
            return None;
        }
    }
    match (std, encoded.len()) {
        (false, 1) => out.push_str(&encoded[0]),
        (true, 1) => {
            out.push_str("St");
            out.push_str(&encoded[0]);
        }
        (std, _) => {
            out.push('N');
            if std {
                out.push_str("St");
            }
            for e in &encoded {
                out.push_str(e);
            }
            out.push('E');
        }
    }
    Some(out)
}

/// Whether the type name `hay` names `needle` (as itself: not a longer
/// name, nor a type nested in it), as `Foo`, `Foo *`, `const Foo &`, or a
/// template argument.
pub(super) fn names_type(hay: &str, needle: &str) -> bool {
    let ident = |b: u8| b.is_ascii_alphanumeric() || b == b'_';
    let h = hay.as_bytes();
    let mut from = 0;
    while let Some(at) = hay[from..].find(needle) {
        let start = from + at;
        let end = start + needle.len();
        let before_ok = start == 0 || (!ident(h[start - 1]) && h[start - 1] != b':');
        let after_ok = end == h.len() || (!ident(h[end]) && !hay[end..].starts_with("::"));
        if before_ok && after_ok {
            return true;
        }
        from = start + 1;
    }
    false
}

/// A function's name without its scopes and parameters (`f` of
/// `ns::C::f(int) const`).
pub(super) fn short_name(name: &str) -> &str {
    let unqualified = turbonop_program_model::templates::strip_parameters(name);
    match turbonop_program_model::members::scopes(name).first() {
        Some(scope) => unqualified
            .strip_prefix(*scope)
            .and_then(|r| r.strip_prefix("::"))
            .unwrap_or(unqualified),
        None => unqualified,
    }
}

#[cfg(test)]
mod tests {
    use super::{itanium, names_type};

    #[test]
    fn itanium_type_names_round_trip() {
        for (name, want) in [
            ("Padded", Some("6Padded")),
            ("foo::bar", Some("N3foo3barE")),
            ("std::string_view_like", Some("St16string_view_like")),
            ("std::a::b", Some("NSt1a1bE")),
            ("Pair<int, unsigned long>", Some("4PairIimE")),
            ("ns::Box<char16_t>", Some("N2ns3BoxIDsEE")),
            // (A repeated component, or a class argument: substitutions.)
            ("a::a", None),
            ("Vec<Foo>", None),
            ("(anonymous namespace)::X", None),
            ("Func<int (*)(int)>", None),
        ] {
            let got = itanium(name);
            assert_eq!(got.as_deref(), want, "{name}");
            // As a typeinfo name, our demangler reads it back.
            if let Some(m) = got {
                let back = turbonop_demangle::itanium::demangle(&format!("_ZTS{m}")).unwrap();
                assert_eq!(back, format!("typeinfo name for {name}"), "{m}");
            }
        }
    }

    #[test]
    fn a_type_named_in_another() {
        assert!(names_type("Foo *", "Foo"));
        assert!(names_type("const Foo &", "Foo"));
        assert!(names_type("std::vector<Foo, std::allocator<Foo> >", "Foo"));
        assert!(!names_type("FooBar", "Foo"));
        assert!(!names_type("Foo::Inner", "Foo"));
        assert!(!names_type("ns::Foo", "Foo"));
        assert!(names_type("ns::Foo", "ns::Foo"));
    }
}

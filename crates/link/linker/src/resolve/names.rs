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

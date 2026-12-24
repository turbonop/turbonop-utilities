//! Functions' names without their template arguments and parameters.

/// `name` with every template argument list emptied (`f<int>` becomes
/// `f<>`) and its parameter list removed, if it has template arguments.
pub fn template_family(name: &str) -> Option<String> {
    let name = strip_parameters(name);
    if !name.contains('<') {
        return None;
    }
    let mut out = String::with_capacity(name.len());
    let mut depth = 0usize;
    let mut chars = name.char_indices().peekable();
    while let Some((i, c)) = chars.next() {
        let operator_before = name[..i].ends_with("operator");
        match c {
            '<' if operator_before => {
                // `operator<`, `operator<<`, `operator<=`, `operator<=>`.
                let operator = less_than_operator(&name[i..]);
                out.push_str(operator);
                for _ in 1..operator.len() {
                    chars.next();
                }
            }
            '>' if operator_before => out.push('>'),
            '-' if depth == 0 && name[i..].starts_with("->") && operator_before => {
                out.push_str("->");
                chars.next();
            }
            // (Rust's `fn(u8) -> u8`: it closes nothing.)
            '-' if depth > 0 && name[i..].starts_with("->") => {
                chars.next();
            }
            '<' => {
                if depth == 0 {
                    out.push('<');
                }
                depth += 1;
            }
            '>' if depth > 0 => {
                depth -= 1;
                if depth == 0 {
                    out.push('>');
                }
            }
            _ if depth == 0 => out.push(c),
            _ => {}
        }
    }
    (out.len() < name.len()).then_some(out)
}

/// A function's demangled name without its parameters or its return type,
/// which a template's has in the Itanium C++ ABI: `int f<int>(int)` is
/// `f<int>`.
pub fn without_return_type(name: &str) -> &str {
    let name = strip_parameters(name);
    let mut depth = 0usize;
    let mut start = 0;
    for (i, c) in name.char_indices() {
        match c {
            // (A conversion's name has spaces, and an operator's brackets.)
            'o' if depth == 0
                && name[i..].starts_with("operator")
                && (i == start || name[..i].ends_with(':')) =>
            {
                break;
            }
            '<' | '(' | '[' | '{' => depth += 1,
            '>' if name[..i].ends_with('-') => {}
            '>' | ')' | ']' | '}' => depth = depth.saturating_sub(1),
            ' ' if depth == 0 => start = i + 1,
            _ => {}
        }
    }
    &name[start..]
}

/// The operator that `text` begins with, one with a `<` first: what
/// follows can be its template arguments (`<<<char>` is `<<` of `char`,
/// and `<<char>` is `<`).
fn less_than_operator(text: &str) -> &'static str {
    let is = |operator: &&&str| text.starts_with(**operator);
    if let Some(operator) = ["<=>", "<=", "<<="].iter().find(is) {
        return operator;
    }
    match text.strip_prefix("<<") {
        Some(after) if after.is_empty() || after.starts_with([' ', '<', ':', '(', '[']) => "<<",
        _ => "<",
    }
}

/// A function name without its parameter list (and the qualifiers after
/// it): `C::f(int) const` becomes `C::f`.
pub fn strip_parameters(name: &str) -> &str {
    let trimmed = name.trim_end();
    let mut end = trimmed.len();
    // Qualifiers after the parameters.
    for q in [" const", " volatile", " &&", " &", " override", " final"] {
        if let Some(t) = trimmed[..end].strip_suffix(q) {
            end = t.len();
        }
    }
    let body = &trimmed[..end];
    if !body.ends_with(')') {
        return name;
    }
    let mut depth = 0i32;
    for (i, c) in body.char_indices().rev() {
        match c {
            ')' => depth += 1,
            '(' => {
                depth -= 1;
                if depth == 0 {
                    // `operator()` keeps its name's parentheses.
                    let head = &body[..i];
                    return if head.is_empty() || head.ends_with("operator") {
                        name
                    } else {
                        head
                    };
                }
            }
            _ => {}
        }
    }
    name
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parameters() {
        assert_eq!(strip_parameters("C::f(int, char*) const"), "C::f");
        assert_eq!(strip_parameters("f(void (*)(int))"), "f");
        assert_eq!(strip_parameters("C::operator()(int)"), "C::operator()");
        assert_eq!(strip_parameters("operator()"), "operator()");
        assert_eq!(strip_parameters("f<void(int)>(int)"), "f<void(int)>");
        assert_eq!(strip_parameters("data"), "data");
        assert_eq!(strip_parameters("x (in f())"), "x ");
        assert_eq!(strip_parameters("f() &&"), "f");
    }

    #[test]
    fn return_types() {
        for (name, without) in [
            ("int f<int>(int const*, int)", "f<int>"),
            (
                "a::B<int>& a::f<a::B<int> >(a::B<int>&)",
                "a::f<a::B<int> >",
            ),
            (
                "decltype ((x)+(y)) add<int, int>(int, int)",
                "add<int, int>",
            ),
            (
                "void (anonymous namespace)::f<int>()",
                "(anonymous namespace)::f<int>",
            ),
            (
                "A::operator B<int> const*<int>() const",
                "A::operator B<int> const*<int>",
            ),
            ("bool operator< <int>(A<int>, int)", "operator< <int>"),
            ("C::f(int) const", "C::f"),
            (
                "<fn(u8) -> u8 as a::T>::call::<&str>",
                "<fn(u8) -> u8 as a::T>::call::<&str>",
            ),
        ] {
            assert_eq!(without_return_type(name), without);
        }
    }

    #[test]
    fn families() {
        assert_eq!(
            template_family("std::vector<int,std::allocator<int> >::push_back(const int&)")
                .as_deref(),
            Some("std::vector<>::push_back")
        );
        assert_eq!(
            template_family("twice<__int64>(__int64)").as_deref(),
            Some("twice<>")
        );
        assert_eq!(template_family("f(int)"), None);
        assert_eq!(
            template_family("a::map<fn(u8) -> u8, &str>::{closure#0}(u8)").as_deref(),
            Some("a::map<>::{closure#0}")
        );
        assert_eq!(
            template_family("C<int>::operator<(const C<int>&) const").as_deref(),
            Some("C<>::operator<")
        );
        assert_eq!(
            template_family("std::basic_ostream<char>::operator<<(int)").as_deref(),
            Some("std::basic_ostream<>::operator<<")
        );
        // (Their own arguments, too, however little is between.)
        for (name, family) in [
            ("operator<<<char>(int)", "operator<<<>"),
            ("operator<< <char>(int)", "operator<< <>"),
            ("operator<<char>(char)", "operator<<>"),
            ("operator<=><int>(int)", "operator<=><>"),
            ("operator><int>(int)", "operator><>"),
        ] {
            assert_eq!(template_family(name).as_deref(), Some(family), "{name}");
        }
        assert_eq!(
            template_family("S<int>::operator->()").as_deref(),
            Some("S<>::operator->")
        );
        assert_eq!(
            template_family("A<B<C<D> > >::x").as_deref(),
            Some("A<>::x")
        );
        // Unbalanced names don't panic.
        assert_eq!(template_family("a<b").as_deref(), Some("a<"));
        let _ = template_family("a>b<");
    }
}

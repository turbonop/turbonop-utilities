//! A class's name, in the spelling of functions' names in a PDB.
//!
//! What a type descriptor, or a public symbol, names is demangled:
//! ``C<class `int __cdecl main(int,char * *)'::`2'::<lambda_1>,int>``. A
//! function's record in the PDB has the compiler's own spelling:
//! ``C<`main'::`2'::<lambda_1>,int>::f``.

/// `class` with the functions it is local to, or that its arguments are,
/// named alone, and no `class`, `struct`, `union`, or `enum`; or as it is, if
/// that isn't followed (operators whose names have brackets or spaces).
pub(super) fn recorded(class: &str) -> String {
    shortened(class).unwrap_or_else(|| class.to_string())
}

fn shortened(name: &str) -> Option<String> {
    const KEYWORDS: [&str; 4] = ["class ", "struct ", "union ", "enum "];
    let mut out = String::with_capacity(name.len());
    let mut rest = name;
    while let Some(c) = rest.chars().next() {
        if c == '`' {
            let end = closing(rest)?;
            out.push('`');
            out.push_str(&scope(&rest[1..end])?);
            out.push('\'');
            rest = &rest[end + 1..];
            continue;
        }
        let starts = !out.ends_with(|c: char| c.is_alphanumeric() || c == '_');
        let keyword = KEYWORDS.iter().find_map(|k| rest.strip_prefix(k));
        if let (true, Some(after)) = (starts, keyword) {
            rest = after;
            continue;
        }
        out.push(c);
        rest = &rest[c.len_utf8()..];
    }
    Some(out)
}

/// Where the quotation that `text` starts with ends (its `'`).
fn closing(text: &str) -> Option<usize> {
    let mut depth = 0u32;
    for (i, c) in text.char_indices() {
        match c {
            '`' => depth += 1,
            '\'' => {
                depth = depth.checked_sub(1)?;
                if depth == 0 {
                    return Some(i);
                }
            }
            _ => {}
        }
    }
    None
}

/// What a scope's quotation holds, shortened: a function's qualified name, of
/// its whole declaration; anything else (`2`, `anonymous namespace`) as it is.
fn scope(held: &str) -> Option<String> {
    if let Some(i) = held.find("operator")
        && !held[i..].starts_with("operator()")
    {
        return None;
    }
    let (mut depth, mut quoted) = (0u32, 0u32);
    let mut start = 0;
    for (i, c) in held.char_indices() {
        match c {
            '`' => quoted += 1,
            '\'' => quoted = quoted.saturating_sub(1),
            _ if quoted > 0 => {}
            '<' => depth += 1,
            '>' => depth = depth.checked_sub(1)?,
            _ if depth > 0 => {}
            ' ' => start = i + 1,
            // (`operator()`'s own aren't its arguments'.)
            '(' if held[..i].ends_with("operator") => {}
            '(' => return shortened(&held[start..i]),
            _ => {}
        }
    }
    Some(held.to_string())
}

#[cfg(test)]
mod tests {
    use super::recorded;

    #[test]
    fn classes_local_to_functions() {
        for (demangled, short) in [
            ("a::C<int>", "a::C<int>"),
            ("a::C<class b::subclass ,struct D>", "a::C<b::subclass ,D>"),
            (
                "F<class `int __cdecl main(int,char * *)'::`2'::<lambda_1>,int>",
                "F<`main'::`2'::<lambda_1>,int>",
            ),
            (
                "`public: void __cdecl a::B<struct C>::f(void (__cdecl *)(int))const '::`5'::D",
                "`a::B<C>::f'::`5'::D",
            ),
            (
                "``public: void __cdecl `f(int)'::`2'::<lambda_1>::operator()(int)const '::`3'::E",
                "``public: void __cdecl `f(int)'::`2'::<lambda_1>::operator()(int)const '::`3'::E",
            ),
            (
                "`public: void __cdecl `int __cdecl f(int)'::`2'::<lambda_1>::operator()(int)const '::`3'::E",
                "``f'::`2'::<lambda_1>::operator()'::`3'::E",
            ),
            ("`anonymous namespace'::C", "`anonymous namespace'::C"),
            // (Not followed: as they are.)
            (
                "`bool __cdecl operator<(class A,class A)'::`2'::B",
                "`bool __cdecl operator<(class A,class A)'::`2'::B",
            ),
            ("`", "`"),
            ("`>(", "`>("),
            ("`>('", "`>('"),
        ] {
            assert_eq!(recorded(demangled), short);
        }
    }
}

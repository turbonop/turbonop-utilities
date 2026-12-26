//! What Visual C++ calls a type, spelled as it calls a function.
//!
//! It records a class of an unnamed namespace as
//! `` `anonymous-namespace'::C ``, and one local to a function as
//! `f::__l2::C`; and the functions of each as (and the linker's names, and
//! undname's) `` `anonymous namespace'::C::g `` and `` `f'::`2'::C::g ``.

const RECORDED: &str = "`anonymous-namespace'";
const NAMED: &str = "`anonymous namespace'";
/// Before the number of the block of a function that a type is local to.
const BLOCK: &str = "::__l";

/// The type's name `recorded`, in the spelling of functions' names.
pub(crate) fn respell(recorded: String) -> String {
    let recorded = unhashed(recorded);
    if !recorded.contains(RECORDED) && !recorded.contains(BLOCK) {
        return recorded;
    }
    blocks_quoted(&recorded.replace(RECORDED, NAMED))
}

/// `name`, a function's or a variable's too, with an unnamed namespace named
/// as such where Visual C++ names it by a hash of its file's name, among
/// template arguments: `A0x25bfb7d4::C`.
pub(crate) fn unhashed(name: String) -> String {
    const HASHED: &str = "A0x";
    const DIGITS: usize = 8;
    if !name.contains(HASHED) {
        return name;
    }
    let mut out = String::with_capacity(name.len() + NAMED.len());
    let mut rest = name.as_str();
    while let Some(at) = rest.find(HASHED) {
        let (before, from) = rest.split_at(at);
        out.push_str(before);
        let hash = &from.as_bytes()[HASHED.len()..];
        let is_one = hash.len() >= DIGITS
            && hash[..DIGITS].iter().all(u8::is_ascii_hexdigit)
            // (Or alone: the scope of an inlined function.)
            && (hash.len() == DIGITS || hash[DIGITS..].starts_with(b"::"))
            && !out.ends_with(|c: char| c.is_alphanumeric() || matches!(c, '_' | '$'));
        let end = if is_one {
            // (`?A0x25bfb7d4::f`, too: how it names the function of a static.)
            if out.ends_with('?') {
                out.pop();
            }
            out.push_str(NAMED);
            HASHED.len() + DIGITS
        } else {
            out.push_str(HASHED);
            HASHED.len()
        };
        rest = &from[end..];
    }
    out.push_str(rest);
    out
}

/// `name` with each path that a block's number ends (`a::f::__l2::`) quoted
/// (`` `a::f'::`2':: ``).
fn blocks_quoted(name: &str) -> String {
    if !name.contains(BLOCK) {
        return name.to_string();
    }
    let mut out = String::with_capacity(name.len() + 16);
    // Where the path being read starts in `out`, and those it is among the
    // arguments of.
    let mut start = 0;
    let mut around: Vec<usize> = Vec::new();
    let mut quoted = 0u32;
    let mut rest = name;
    while let Some(c) = rest.chars().next() {
        if quoted == 0 {
            if let Some((number, after)) = block(rest) {
                out.insert(start, '`');
                out.push_str("'::`");
                out.push_str(number);
                out.push_str("'::");
                rest = after;
                continue;
            }
            // (An operator's `<`, `>`, `,`, or `()` is its name.)
            if let Some(symbol) = rest.strip_prefix("::operator") {
                let end = match symbol.strip_prefix("()") {
                    Some(_) => 2,
                    None => symbol
                        .find(|c: char| !"+-*/%^&|~!=<>,[]".contains(c))
                        .unwrap_or(symbol.len()),
                };
                let (operator, after) = rest.split_at("::operator".len() + end);
                out.push_str(operator);
                rest = after;
                continue;
            }
        }
        out.push(c);
        rest = &rest[c.len_utf8()..];
        match c {
            '`' => quoted += 1,
            '\'' => quoted = quoted.saturating_sub(1),
            _ if quoted > 0 => {}
            '<' | '(' => {
                around.push(start);
                start = out.len();
            }
            '>' | ')' => start = around.pop().unwrap_or(start),
            ',' | ' ' | '*' | '&' => start = out.len(),
            _ => {}
        }
    }
    out
}

/// The number of the block that `rest` starts with (`::__l2::`), and what is
/// after it.
fn block(rest: &str) -> Option<(&str, &str)> {
    let digits = rest.strip_prefix(BLOCK)?;
    let end = digits.find(|c: char| !c.is_ascii_digit())?;
    let after = digits[end..].strip_prefix("::")?;
    (end > 0).then_some((&digits[..end], after))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn as_functions_are_named() {
        for (recorded, named) in [
            ("a::C<int>", "a::C<int>"),
            ("a::__list::C", "a::__list::C"),
            ("a::`anonymous-namespace'::C", "a::`anonymous namespace'::C"),
            ("a::f::__l2::<lambda_1>", "`a::f'::`2'::<lambda_1>"),
            (
                "`anonymous-namespace'::C::f::__l85::<lambda_1>",
                "``anonymous namespace'::C::f'::`85'::<lambda_1>",
            ),
            (
                "f::__l2::<lambda_1>::operator()::__l3::X",
                "``f'::`2'::<lambda_1>::operator()'::`3'::X",
            ),
            (
                "C::operator<<::__l2::X::operator>::__l4::Y",
                "``C::operator<<'::`2'::X::operator>'::`4'::Y",
            ),
            (
                "a::B<c::f::__l2::D,g::__l1::E const &>::h",
                "a::B<`c::f'::`2'::D,`g'::`1'::E const &>::h",
            ),
            ("B<int>::f::__l9::D", "`B<int>::f'::`9'::D"),
            (
                "B<`f'::`2'::<lambda_1> >::g::__l1::D",
                "`B<`f'::`2'::<lambda_1> >::g'::`1'::D",
            ),
            (
                "f<a::A0x25bfb7d4::C *,`a::A0x25bfb7d4::g'::`2'::<lambda_1> >",
                "f<a::`anonymous namespace'::C *,`a::`anonymous namespace'::g'::`2'::<lambda_1> >",
            ),
            ("A0x25bfb7d4::C", "`anonymous namespace'::C"),
            ("?A0x25bfb7d4::f", "`anonymous namespace'::f"),
            ("?A0x::f", "?A0x::f"),
            ("a::?A0x25bfb7d4", "a::`anonymous namespace'"),
            ("A0x25bfb7d4e", "A0x25bfb7d4e"),
            ("BA0x25bfb7d4::C", "BA0x25bfb7d4::C"),
            ("A0x25bfb7d::C::A0x", "A0x25bfb7d::C::A0x"),
            // (Nothing that isn't one, and nothing amiss with what is cut.)
            ("f::__l::D", "f::__l::D"),
            ("f::__l2", "f::__l2"),
            (">>::__l2::D", "`>>'::`2'::D"),
        ] {
            assert_eq!(respell(recorded.into()), named);
        }
    }
}

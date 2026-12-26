//! The tables of Rust's trait objects, in every format.
//!
//! A `&dyn Trait` is two pointers: to the object, and to a table for its
//! type and the trait. rustc puts in the table what drops the object (null
//! if there is nothing to drop), the object's size and alignment, then the
//! trait's methods, those of the traits above it among them. A method that
//! an object can't have (`where Self: Sized`) has no place, or an empty
//! one; and a trait with several above it can have pointers to their
//! tables, too, for a `&dyn Trait` made into a `&dyn` of one of them.
//!
//! With full debug information (`-C debuginfo=2`), each table is a variable
//! named `<Type as Trait>::{vtable}`. With less, and in a program with none,
//! no symbol names one, and it is found by what is in it: see [`unnamed`].

use turbonop_hash::Set;

use super::itanium::{Word, Words};
use super::{At, Object, Slot, Span, TableAt, Vtable, section_of};

/// The type and the trait of a table's symbol: `<T as Trait>::{vtable}`.
/// (A `dyn Send`, which has no methods, is a table of no trait: `_`.)
pub(super) fn class_of(name: &str) -> Option<(String, Option<String>)> {
    let (ty, of) = type_and_trait(name.strip_suffix("::{vtable}")?)?;
    Some((ty.to_string(), (of != "_").then(|| of.to_string())))
}

/// `T` and `Trait` of the whole of `<T as Trait>`.
fn type_and_trait(name: &str) -> Option<(&str, &str)> {
    let inner = name.strip_prefix('<')?.strip_suffix('>')?;
    let mut depth = 0usize;
    let mut previous = ' ';
    let mut at = None;
    for (i, c) in inner.char_indices() {
        match c {
            '<' | '(' | '[' => depth += 1,
            // (`->` closes nothing.)
            '>' if previous == '-' => {}
            '>' | ')' | ']' => depth = depth.checked_sub(1)?,
            ' ' if depth == 0 && at.is_none() && inner[i..].starts_with(" as ") => at = Some(i),
            _ => {}
        }
        previous = c;
    }
    let at = at.filter(|_| depth == 0)?;
    Some((&inner[..at], &inner[at + 4..]))
}

/// The type that `name`, a function's, drops: `core::ptr::drop_glue<T>`'s
/// (`drop_in_place<T>`'s, before Rust 1.94), with its parameters or not.
fn dropped(name: &str) -> Option<&str> {
    let rest = ["drop_glue", "drop_in_place"]
        .iter()
        .find_map(|f| name.strip_prefix("core::ptr::")?.strip_prefix(f))?;
    // (`drop_in_place::<T>`, as a symbol's own name has it.)
    let rest = rest.strip_prefix("::").unwrap_or(rest).strip_prefix('<')?;
    let mut depth = 1usize;
    let mut previous = ' ';
    for (i, c) in rest.char_indices() {
        match c {
            '<' => depth += 1,
            '>' if previous == '-' => {}
            '>' => {
                depth -= 1;
                if depth == 0 {
                    return Some(&rest[..i]);
                }
            }
            _ => {}
        }
        previous = c;
    }
    None
}

/// The type whose method `name`, a function's, is: `<T as Trait>::method`'s.
fn implementor(name: &str) -> Option<&str> {
    let mut depth = 0usize;
    let mut previous = ' ';
    for (i, c) in name.char_indices() {
        match c {
            '<' => depth += 1,
            '>' if previous == '-' => {}
            '>' => {
                depth = depth.checked_sub(1)?;
                if depth == 0 {
                    let (whole, rest) = name.split_at(i + 1);
                    return rest
                        .starts_with("::")
                        .then(|| type_and_trait(whole))
                        .flatten()
                        .map(|(ty, _)| ty);
                }
            }
            _ if depth == 0 => return None,
            _ => {}
        }
        previous = c;
    }
    None
}

/// The type that `name`, a method a trait has for every type, is of: a
/// PDB's `a::Trait::method<T, ...>()`, whose first argument is the type.
/// (An implementation's own, `a::{impl#0}::method<U>`, gives those of the
/// `impl`; a free function's path has no type's or trait's name in it.)
fn provided(name: &str) -> Option<&str> {
    let (path, rest) = name.split_once('<')?;
    let mut parts = path.rsplit("::");
    let (_method, of, _module) = (parts.next()?, parts.next()?, parts.next()?);
    if path.contains('{') || !of.starts_with(|c: char| c.is_ascii_uppercase()) {
        return None;
    }
    let mut depth = 0usize;
    let mut previous = ' ';
    for (i, c) in rest.char_indices() {
        match c {
            '<' | '(' | '[' => depth += 1,
            '>' if previous == '-' => {}
            '>' | ',' if depth == 0 => return Some(&rest[..i]).filter(|t| t.contains("::")),
            '>' | ')' | ']' => depth = depth.checked_sub(1)?,
            _ => {}
        }
        previous = c;
    }
    None
}

/// The type a table is for: `dropped`, whose drop function it has, unless
/// its methods (`names`: those that are one function's) are better said to be
/// another's. The linker folds the functions that drop a `String` and a
/// `Vec<u8>` into one, with one's name; a method that names its type settles
/// it, and one in an `impl` of the type's module is a sign of it.
fn told_by_methods(dropped: String, names: &[&str]) -> String {
    let exact = |name: &str| {
        implementor(name)
            .or_else(|| provided(name))
            .map(str::to_string)
    };
    let module = |ty: &str| {
        let path = ty.split('<').next().unwrap_or(ty);
        path.rsplit_once("::").map(|(m, _)| format!("{m}::{{impl#"))
    };
    let said: Vec<String> = names.iter().filter_map(|n| exact(n)).collect();
    let score = |ty: &String| {
        let of_module = module(ty);
        let near = names.iter().filter(|n| {
            of_module
                .as_ref()
                .is_some_and(|m| n.starts_with(m.as_str()))
        });
        2 * said.iter().filter(|t| *t == ty).count() + near.count()
    };
    let mut best = (score(&dropped) + 1, &dropped);
    for ty in &said {
        let of = score(ty);
        if of > best.0 {
            best = (of, ty);
        }
    }
    best.1.clone()
}

/// What the second and third words of a table at `start` say of its
/// object, if they are a size and an alignment.
fn object(
    start: u64,
    drops: bool,
    sections: &[(String, Span)],
    words: &Words<'_>,
) -> Option<Object> {
    /// The greatest alignment a type can have.
    const MOST: u64 = 1 << 29;
    let width = u64::from(words.width);
    let number = |i: u64| {
        let at = start.checked_add(i * width)?;
        // (A small number is a function's, too, in a WebAssembly module.)
        if words.wasm {
            return words.number(at, width);
        }
        match words.word(at, sections)? {
            Word::Value(v) => u64::try_from(v).ok(),
            _ => None,
        }
    };
    let (size, align) = (number(1)?, number(2)?);
    (align.is_power_of_two() && align <= MOST && size.is_multiple_of(align)).then_some(Object {
        size,
        align,
        drops,
    })
}

/// The slot at `offset`, which holds `word`.
fn slot(offset: u64, word: &Word, at: &At<'_>, class: &str) -> Slot {
    let (target, names, own) = match word {
        Word::Code(target) => {
            let (names, own) = at.names(*target, class);
            (*target, names, own)
        }
        Word::Import(name) => (0, [name.clone()].into(), [].into()),
        // (The table of a trait above this one.)
        Word::Address(a) => {
            let table = |name: &&String| class_of(name).is_some();
            let names = at.symbols(*a).map(|s| &s.name).find(table);
            (*a, names.into_iter().cloned().collect(), [].into())
        }
        Word::Value(_) => (0, [].into(), [].into()),
    };
    Slot {
        offset,
        target,
        names,
        own,
    }
}

/// The table of the symbol `t`, for the type `class` and the trait `of`.
pub(super) fn table(
    t: &TableAt<'_>,
    class: String,
    of: Option<String>,
    at: &At<'_>,
    sections: &[(String, Span)],
    words: &Words<'_>,
) -> Vtable {
    let width = u64::from(words.width).max(1);
    let word = |i: u64| {
        let here = t.addr.checked_add(i.checked_mul(width)?)?;
        words.word(here, sections)
    };
    let drop = word(0);
    let drops = matches!(drop, Some(Word::Code(_) | Word::Import(_)));
    let object = object(t.addr, drops, sections, words);
    let mut slots = Vec::new();
    if let Some(drop) = drop.filter(|_| drops) {
        slots.push(slot(0, &drop, at, &class));
    }
    for i in 3..t.size / width {
        // (A hostile image's symbol can claim any size: the bytes end it.)
        let Some(word) = word(i) else { break };
        slots.push(slot(i * width, &word, at, &class));
    }
    Vtable {
        name: t.name.to_string(),
        aliases: Vec::new(),
        class,
        for_base: of,
        rva: t.addr,
        section: section_of(sections, t.addr).map_or_else(String::new, |(n, _)| n.clone()),
        sized: true,
        by_rtti: false,
        by_use: false,
        object,
        slots,
    }
}

/// The tables none of `named` is, by what is in them: each of `pointers`
/// (its data's: where each is, and what it points to) to
///
/// - the function that drops a type, with a size and an alignment after it;
/// - a method of a trait's (`<T as Trait>::method`), with a size and an
///   alignment before it, and a null before those: a type with nothing to
///   drop.
///
/// Its functions follow one after another, up to a null or the next table:
/// at least those (an empty place among them ends it early). Which trait it
/// is for isn't said: a trait's table has the methods of those above it.
pub(super) fn unnamed(
    pointers: &[(u64, u64)],
    named: &[Vtable],
    at: &At<'_>,
    sections: &[(String, Span)],
    words: &Words<'_>,
) -> Vec<Vtable> {
    let width = u64::from(words.width).max(1);
    let known: Set<u64> = named
        .iter()
        .flat_map(|t| t.slots.iter().map(|s| t.rva.saturating_add(s.offset)))
        .collect();
    let word = |start: u64, i: u64| words.word(start.checked_add(i * width)?, sections);
    // Where each starts, its type, and its object.
    let mut starts: Vec<(u64, String, Object)> = Vec::new();
    for &(place, target) in pointers {
        if known.contains(&place) {
            continue;
        }
        // (A type is said by one name: of several, folded together, which
        // is meant isn't.)
        let only = |of: fn(&str) -> Option<&str>| {
            let mut types = at.symbols(target).filter_map(|s| of(&s.name));
            let first = types.next()?;
            types.all(|t| t == first).then(|| first.to_string())
        };
        if let Some(ty) = only(dropped) {
            if let Some(object) = object(place, true, sections, words) {
                starts.push((place, ty, object));
            }
        } else if let Some(ty) = only(implementor)
            && let Some(start) = place.checked_sub(3 * width)
            && word(start, 0) == Some(Word::Value(0))
            && let Some(object) = object(start, false, sections, words)
        {
            starts.push((start, ty, object));
        }
    }
    starts.sort_by_key(|s| s.0);
    starts.dedup_by_key(|s| s.0);
    let mut out = Vec::with_capacity(starts.len());
    for (k, (start, ty, object)) in starts.iter().enumerate() {
        // (Nor past its section: another's pointers can follow.)
        let next = starts.get(k + 1).map_or(u64::MAX, |s| s.0);
        let end = section_of(sections, *start)
            .map_or(next, |(_, s)| next.min(s.addr.saturating_add(s.size)));
        let mut words_of = Vec::new();
        for i in 3.. {
            let offset = i * width;
            if start.saturating_add(offset) >= end {
                break;
            }
            match word(*start, i) {
                Some(w @ (Word::Code(_) | Word::Import(_))) => words_of.push((offset, w)),
                _ => break,
            }
        }
        let methods: Vec<&str> = words_of
            .iter()
            .filter_map(|(_, w)| {
                let Word::Code(target) = w else { return None };
                let mut names = at.symbols(*target).map(|s| s.name.as_str());
                let first = names.next()?;
                names.all(|n| n == first).then_some(first)
            })
            .collect();
        let ty = &match object.drops {
            true => told_by_methods(ty.clone(), &methods),
            false => ty.clone(),
        };
        let drop = word(*start, 0).filter(|_| object.drops).map(|w| (0, w));
        let slots = drop.iter().chain(&words_of);
        let slots = slots.map(|(o, w)| slot(*o, w, at, ty)).collect();
        out.push(Vtable {
            name: format!("<{ty} as _>::{{vtable}}"),
            aliases: Vec::new(),
            class: ty.clone(),
            for_base: None,
            rva: *start,
            section: section_of(sections, *start).map_or_else(String::new, |(n, _)| n.clone()),
            sized: false,
            by_rtti: false,
            by_use: false,
            object: Some(*object),
            slots,
        });
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_of_tables() {
        let of = |name: &str| class_of(name).map(|(t, b)| (t, b.unwrap_or_default()));
        let pair = |a: &str, b: &str| Some((a.to_string(), b.to_string()));
        assert_eq!(of("<a::T as b::U>::{vtable}"), pair("a::T", "b::U"));
        assert_eq!(of("<a::T as _>::{vtable}"), pair("a::T", ""));
        // The type and the trait can each have ` as ` and `->` in them.
        assert_eq!(
            of("<a::V<<b::T as c::I>::Item, fn(u8) -> u8> as d::F<(<x as y>::z)>>::{vtable}"),
            pair(
                "a::V<<b::T as c::I>::Item, fn(u8) -> u8>",
                "d::F<(<x as y>::z)>"
            )
        );
        for other in [
            "",
            "::{vtable}",
            "<>::{vtable}",
            "<a>::{vtable}",
            "<a as b>::{vtable_type}",
            "<a as b>>::{vtable}",
            "<a> as b>::{vtable}",
            "vtable for a",
        ] {
            assert_eq!(of(other), None, "{other}");
        }
    }

    /// Dropped by a function that is several types', folded together: the
    /// one its methods are of.
    #[test]
    fn a_type_by_its_methods() {
        let told = |dropped: &str, names: &[&str]| told_by_methods(dropped.to_string(), names);
        let string = [
            "alloc::string::{impl#63}::write_str()",
            "alloc::string::{impl#63}::write_char()",
            "core::fmt::Write::write_fmt<alloc::string::String>()",
        ];
        let vec = "alloc::vec::Vec<u8, alloc::alloc::Global>";
        assert_eq!(told(vec, &string), "alloc::string::String");
        // (Of generic types: whole.)
        let adapter = [
            "a::write_fmt::{impl#0}::write_str<b::Err>()",
            "core::fmt::Write::write_char<a::write_fmt::Adapter<b::Err>>()",
            "core::fmt::Write::write_fmt<a::write_fmt::Adapter<b::Err>>()",
        ];
        let cursor = "a::write_fmt::Adapter<c::Cursor<&mut [u8]>>";
        assert_eq!(told(cursor, &adapter), "a::write_fmt::Adapter<b::Err>");
        // Nothing says another; or a type's own method, folded with one.
        assert_eq!(told("a::T", &["a::{impl#1}::fmt()"]), "a::T");
        assert_eq!(told("a::T", &["b::Vec::len<u8>()", "c::f<d::U>()"]), "a::T");
        assert_eq!(told("a::T", &[]), "a::T");
    }

    #[test]
    fn functions_that_tell_a_type() {
        for (name, ty) in [
            (
                "core::ptr::drop_glue<a::T<u8>>(*mut a::T<u8>)",
                Some("a::T<u8>"),
            ),
            (
                "core::ptr::drop_in_place::<fn(u8) -> u8>",
                Some("fn(u8) -> u8"),
            ),
            ("core::ptr::drop_in_place<a::T>", Some("a::T")),
            ("core::ptr::drop_glue", None),
            ("core::ptr::drop_glue<a", None),
            ("a::drop_glue<b>", None),
        ] {
            assert_eq!(dropped(name), ty, "{name}");
        }
        for (name, ty) in [
            ("<a::T as b::U>::f", Some("a::T")),
            ("<a::T<u8> as b::U<fn() -> u8>>::f::<u8>", Some("a::T<u8>")),
            ("<a::T>::f", None),
            ("<a::T as b::U>", None),
            ("a::T::f", None),
            ("<a::T as b", None),
            (">", None),
        ] {
            assert_eq!(implementor(name), ty, "{name}");
        }
    }
}

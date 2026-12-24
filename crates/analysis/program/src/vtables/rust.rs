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
        let end = starts.get(k + 1).map_or(u64::MAX, |s| s.0);
        let mut slots = Vec::new();
        if let Some(drop) = word(*start, 0).filter(|_| object.drops) {
            slots.push(slot(0, &drop, at, ty));
        }
        for i in 3.. {
            let offset = i * width;
            if start.saturating_add(offset) >= end {
                break;
            }
            match word(*start, i) {
                Some(w @ (Word::Code(_) | Word::Import(_))) => slots.push(slot(offset, &w, at, ty)),
                _ => break,
            }
        }
        out.push(Vtable {
            name: format!("<{ty} as _>::{{vtable}}"),
            aliases: Vec::new(),
            class: ty.clone(),
            for_base: None,
            rva: *start,
            section: section_of(sections, *start).map_or_else(String::new, |(n, _)| n.clone()),
            sized: false,
            by_rtti: false,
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

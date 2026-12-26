//! Finding a function or datum by the name someone types: the same way in
//! every command.
//!
//! A name is looked for as it is, then as people shorten names: without
//! its parameters (`f` for `f(int)`; `x` for a function's static, `x (in
//! f(int))`), without its scope (`total` for
//! `shop::total(Order const&)`), and without its template arguments
//! (`largest` for `shop::largest<int>(int const*, int)`). The first of
//! these that anything answers to decides; if several do, none is
//! guessed: the [`NotFound`] lists them. A Rust name can be asked for as
//! a PDB records it, too (`f<ref$<str$> >` for `f<&str>`).

use std::collections::hash_map::Entry;
use std::fmt;

use memchr::memmem::Finder;
use turbonop_hash::{Map as HashMap, Set as HashSet};

/// How closely a name answers to the one asked for (least: exactly).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Rank {
    Exact,
    WithoutParameters,
    WithoutScope,
    WithoutArguments,
}

/// The most names an ambiguous one's error lists.
const LISTED: usize = 10;

/// Finds the one item whose name answers to `name`, of those offered. Items
/// are kept by address, so that a function listed twice (as in an ELF
/// file's two symbol tables) is still one.
pub struct Lookup<'n, T> {
    name: &'n str,
    /// The same in Rust's spelling, if it is rustc's for debuggers.
    respelled: Option<String>,
    rank: Rank,
    found: Vec<(u64, String, T)>,
    /// The addresses that answered.
    addresses: HashSet<u64>,
}

/// Why a name found nothing.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NotFound {
    name: String,
    /// The first of the names it could be, if it could be several.
    pub candidates: Vec<String>,
    /// The addresses (or what was offered as them) of those.
    addresses: Vec<u64>,
    /// How many it could be.
    pub count: usize,
}

impl<'n, T> Lookup<'n, T> {
    /// A search for `name`.
    pub fn new(name: &'n str) -> Self {
        Lookup {
            name,
            respelled: turbonop_demangle::rust::debugger::type_name(name).filter(|n| n != name),
            rank: Rank::WithoutArguments,
            found: Vec::new(),
            addresses: HashSet::default(),
        }
    }

    /// Offers the item at `address` named `shown`.
    pub fn offer(&mut self, address: u64, shown: &str, item: impl FnOnce() -> T) {
        let respelled = || self.respelled.as_ref().and_then(|name| rank(name, shown));
        let answers = rank(self.name, shown).or_else(respelled);
        let Some(rank) = answers.filter(|&r| r <= self.rank) else {
            return;
        };
        if rank < self.rank {
            self.rank = rank;
            self.found.clear();
            self.addresses.clear();
        }
        if self.addresses.insert(address) {
            self.found.push((address, shown.to_string(), item()));
        }
    }

    /// Offers every one of `items`: `of` gives an item's address and name.
    /// (As [`Lookup::offer`] of each does, but on every core.)
    pub fn offer_all<'i, I: Sync>(
        &mut self,
        items: &'i [I],
        of: impl Fn(&'i I) -> (u64, &'i str) + Sync,
        mut item: impl FnMut(usize) -> T,
    ) {
        for i in self.candidates(items, |i| of(i).1) {
            let (address, shown) = of(&items[i]);
            self.offer(address, shown, || item(i));
        }
    }

    /// Offers every one of `items`, those of one name as one: `of` gives an
    /// item's name.
    pub fn offer_names<'i, I: Sync>(
        &mut self,
        items: &'i [I],
        of: impl Fn(&'i I) -> &'i str + Sync,
        mut item: impl FnMut(usize) -> T,
    ) {
        let mut ids: HashMap<&str, u64> = HashMap::default();
        for i in self.candidates(items, &of) {
            let shown = of(&items[i]);
            let next = ids.len() as u64;
            if let Entry::Vacant(new) = ids.entry(shown) {
                new.insert(next);
                self.offer(next, shown, || item(i));
            }
        }
    }

    /// Those of `items` that could answer, by index: whose names have the
    /// one looked for in them.
    fn candidates<'i, I: Sync>(
        &self,
        items: &'i [I],
        of: impl Fn(&'i I) -> &'i str + Sync,
    ) -> Vec<usize> {
        let sought = [Some(self.name), self.respelled.as_deref()];
        let sought: Vec<Finder<'_>> = sought.into_iter().flatten().map(Finder::new).collect();
        let could = |i: &'i I| {
            let shown = of(i).as_bytes();
            sought.iter().any(|name| name.find(shown).is_some())
        };
        turbonop_par::map_range(items.len(), 4096, |i| could(&items[i]))
            .into_iter()
            .enumerate()
            .filter_map(|(i, could)| could.then_some(i))
            .collect()
    }

    /// Every item that answers, in the order offered.
    pub fn all(self) -> Vec<T> {
        self.found.into_iter().map(|f| f.2).collect()
    }

    /// The one item that answers.
    ///
    /// # Errors
    ///
    /// If none does, or several do.
    pub fn take(mut self) -> Result<T, NotFound> {
        let count = self.found.len();
        if count == 1
            && let Some((_, _, item)) = self.found.pop()
        {
            return Ok(item);
        }
        let listed = self.found.into_iter().take(LISTED);
        let (addresses, candidates) = listed.map(|f| (f.0, f.1)).unzip();
        Err(NotFound {
            name: self.name.to_string(),
            candidates,
            addresses,
            count,
        })
    }
}

impl NotFound {
    /// With the address of each candidate that another is named as: what is
    /// left to tell them apart (functions of several files, `static`, or a
    /// static library's objects' copies of one). `base` is what an address
    /// is shown with added.
    #[must_use]
    pub fn told_apart(mut self, base: u64) -> Self {
        let names = self.candidates.clone();
        for (name, address) in self.candidates.iter_mut().zip(&self.addresses) {
            if names.iter().filter(|n| *n == name).count() > 1 {
                let address = base.wrapping_add(*address);
                name.push_str(&format!(" at {address:#x}"));
            }
        }
        self
    }

    /// As text, `kind` being what was looked for (`function`).
    pub fn describe(&self, kind: &str) -> String {
        if self.candidates.is_empty() {
            return format!("no {kind} named '{}'", self.name);
        }
        let addressed = self.candidates.iter().any(|c| c.contains(" at 0x"));
        let or_address = if addressed { ", or its address" } else { "" };
        let mut out = format!(
            "'{}' could be any of {}: give more of its name{}:",
            self.name, self.count, or_address
        );
        for c in &self.candidates {
            out.push_str("\n  ");
            out.push_str(c);
        }
        if self.count > self.candidates.len() {
            out.push_str(&format!(
                "\n  and {} more",
                self.count - self.candidates.len()
            ));
        }
        out
    }
}

impl fmt::Display for NotFound {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.describe("function or data"))
    }
}

/// How the names of what a compiler makes for something begin, demangled
/// (Itanium's).
const MADE_FOR: [&str; 14] = [
    "vtable for ",
    "VTT for ",
    "construction vtable for ",
    "typeinfo for ",
    "typeinfo name for ",
    "guard variable for ",
    "reference temporary ",
    "TLS init function for ",
    "TLS wrapper function for ",
    "non-virtual thunk to ",
    "virtual thunk to ",
    "covariant return thunk to ",
    "transaction clone for ",
    "non-transaction clone for ",
];

/// Whether `shown` says first what it is of what it names: `[pdata] f(int)`
/// is what unwinds `f`, on x64 and ARM64.
fn is_labeled(shown: &str) -> bool {
    shown.starts_with('[') && shown.contains("] ")
}

/// How `shown` answers to `name`, if it does.
fn rank(name: &str, shown: &str) -> Option<Rank> {
    if name.is_empty() {
        return None;
    }
    if shown == name {
        return Some(Rank::Exact);
    }
    // (What a compiler makes for something is not that thing: `Shape` isn't
    // `vtable for Shape`, nor `f` `non-virtual thunk to C::f()`.)
    if MADE_FOR
        .iter()
        .any(|m| shown.starts_with(m) && !name.starts_with(m))
        || is_labeled(shown) && !name.starts_with('[')
    {
        return None;
    }
    // (Each place it is in, by the least rank any gives it.)
    shown
        .match_indices(name)
        .filter_map(|(at, _)| {
            let scoped = match at {
                0 => false,
                _ if shown[..at].ends_with("::") && is_scope(&shown[..at]) => true,
                _ => return None,
            };
            let rest = &shown[at + name.len()..];
            if rest.is_empty() || is_parameters(rest) || rest.starts_with(" (in ") {
                return Some(if scoped {
                    Rank::WithoutScope
                } else {
                    Rank::WithoutParameters
                });
            }
            let after = after_arguments(rest)?;
            (after.is_empty() || is_parameters(after)).then_some(Rank::WithoutArguments)
        })
        .min()
}

/// Whether `text` (what precedes a name, ending in `::`) is only the
/// scopes it is in: not within template arguments or parameters.
fn is_scope(text: &str) -> bool {
    let mut depth = 0i32;
    let mut previous = ' ';
    for c in text.chars() {
        match c {
            '(' | '[' | '<' => depth += 1,
            // (`->` closes nothing.)
            '>' if previous == '-' => {}
            ')' | ']' | '>' => depth -= 1,
            _ => {}
        }
        previous = c;
    }
    depth == 0
}

/// What follows the template arguments `rest` starts with.
fn after_arguments(rest: &str) -> Option<&str> {
    if !rest.starts_with('<') {
        return None;
    }
    let (mut depth, mut round) = (0usize, 0usize);
    let mut previous = ' ';
    for (i, c) in rest.char_indices() {
        match c {
            '(' => round += 1,
            ')' => round = round.saturating_sub(1),
            '<' if round == 0 => depth += 1,
            '>' if round == 0 && previous != '-' => {
                depth -= 1;
                if depth == 0 {
                    return Some(&rest[i + 1..]);
                }
            }
            _ => {}
        }
        previous = c;
    }
    None
}

/// Whether `rest` (what follows a function's name) is just its parameters:
/// a parenthesized list, then at most qualifiers (` const`, ` &&`), not
/// more of a name (as `f(int)::{lambda()#1}::operator()` has).
fn is_parameters(rest: &str) -> bool {
    if !rest.starts_with('(') {
        return false;
    }
    let mut depth = 0usize;
    for (i, c) in rest.char_indices() {
        match c {
            '(' => depth += 1,
            ')' => {
                depth -= 1;
                if depth == 0 {
                    let after = &rest[i + 1..];
                    return !after.contains("::") && !after.contains('(');
                }
            }
            _ => {}
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    fn find(name: &str, offers: &[(u64, &str)]) -> Result<u64, Vec<String>> {
        let mut a = Lookup::new(name);
        for &(addr, shown) in offers {
            a.offer(addr, shown, || addr);
        }
        a.take().map_err(|e| e.candidates)
    }

    #[test]
    fn a_static_of_a_function() {
        let offers = [
            (1, "table (in int a::f(int))"),
            (2, "a::table2 (in int a::f(int))"),
            (3, "table (in int a::g(int))"),
        ];
        assert_eq!(find("table2", &offers), Ok(2));
        assert_eq!(find("a::table2", &offers), Ok(2));
        let several = find("table", &offers).unwrap_err();
        assert_eq!(several, [offers[0].1, offers[2].1]);
        assert_eq!(find("f", &offers), Err(vec![]));
    }

    /// A Rust name, as a PDB records it.
    #[test]
    fn as_rustc_spells_it() {
        let offers = [
            (1, "a::f<&str>(&str)"),
            (2, "a::f<u8>(u8)"),
            (3, "a::{impl#0}::g(u8)"),
        ];
        assert_eq!(find("a::f<ref$<str$> >", &offers), Ok(1));
        assert_eq!(find("a::impl$0::g", &offers), Ok(3));
        assert_eq!(find("impl$0::g", &offers), Ok(3));
        assert_eq!(find("a::impl$1::g", &offers), Err(vec![]));
    }

    #[test]
    fn by_name_without_parameters() {
        let lambda = (2, "f(int)::$_0::operator()(int) const");
        assert_eq!(find("f", &[(1, "f(int)"), lambda]), Ok(1));
        assert_eq!(find("f", &[(1, "f(int) const"), (5, "g(int)")]), Ok(1));
        assert_eq!(find("f", &[(1, "f(void (*)(int), char)&&")]), Ok(1));
        // The same function twice (two symbol tables) is one.
        assert_eq!(find("f", &[(1, "f(int)"), (1, "f(int)")]), Ok(1));
        // Overloads: either, so neither.
        assert_eq!(
            find("f", &[(1, "f(int)"), (3, "f(long)")]),
            Err(vec!["f(int)".into(), "f(long)".into()])
        );
        assert_eq!(find("f(long)", &[(1, "f(int)"), (3, "f(long)")]), Ok(3));
        // Not part of a longer name, nor nothing's.
        for shown in ["fg(int)", "f2", "f::g(int)", "f(int", "f(int)(x)"] {
            assert_eq!(find("f", &[(1, shown)]), Err(vec![]), "{shown}");
        }
        assert_eq!(find("", &[(1, "f(int)"), (2, "(int)")]), Err(vec![]));
    }

    #[test]
    fn by_name_without_scope() {
        let order = "shop::total(const shop::Order&)";
        assert_eq!(find("total", &[(1, order), (2, "subtotal(int)")]), Ok(1));
        assert_eq!(find("stock", &[(1, "shop::stock")]), Ok(1));
        assert_eq!(find("Order", &[(1, order)]), Err(vec![]));
        // With its parameters, and with some of its scope.
        assert_eq!(find("total(int)", &[(1, "a::total(int)")]), Ok(1));
        assert_eq!(find("b::f", &[(1, "a::b::f()"), (2, "a::c::f()")]), Ok(1));
        // One without a scope first.
        assert_eq!(find("run", &[(1, "a::run()"), (2, "run()")]), Ok(2));
        assert_eq!(
            find("run", &[(1, "a::run()"), (2, "b::run()")]),
            Err(vec!["a::run()".into(), "b::run()".into()])
        );
        // Not a template argument's, or a parameter's.
        assert_eq!(
            find("T", &[(1, "f<a::T>(a::T)"), (2, "g(a::T)")]),
            Err(vec![])
        );
        // Not what is made for it.
        let thunk = "non-virtual thunk to a::b::f()";
        assert_eq!(find("f", &[(1, "a::b::f()"), (2, thunk)]), Ok(1));
        assert_eq!(find("b", &[(1, "vtable for a::b")]), Err(vec![]));
        assert_eq!(find("vtable for a::b", &[(1, "vtable for a::b")]), Ok(1));
        // In a template's scope.
        assert_eq!(find("push", &[(1, "vec<a::T>::push(a::T)")]), Ok(1));
    }

    #[test]
    fn what_unwinds_a_function_is_not_it() {
        let names = [
            "a::C::f(int)",
            "[pdata] a::C::f(int)",
            "[unwind] a::C::f(int)",
            "[chain-unwind] a::C::f(int)",
        ];
        let find = |name: &str| {
            let mut found = Lookup::new(name);
            found.offer_names(&names, |n| n, |i| i);
            found.all()
        };
        assert_eq!(find("f"), [0]);
        assert_eq!(find("a::C::f"), [0]);
        assert_eq!(find("[pdata] a::C::f(int)"), [1]);
    }

    #[test]
    fn by_name_without_template_arguments() {
        let ints = "shop::largest<int>(const int*, int)";
        assert_eq!(find("largest", &[(1, ints)]), Ok(1));
        assert_eq!(find("shop::largest", &[(1, ints)]), Ok(1));
        assert_eq!(
            find("largest<int>", &[(1, ints), (2, "largest<char>()")]),
            Ok(1)
        );
        assert_eq!(
            find("f", &[(1, "f<(a->*b)(int)>()"), (2, "f<x<y>>::g()")]),
            Ok(1)
        );
    }

    /// Offered all at once, the same are found as one by one.
    #[test]
    fn offered_at_once() {
        let names: Vec<String> = (0..20_000)
            .map(|i| match i % 5 {
                0 => format!("ns{i}::f(int)"),
                1 => format!("g<{i}>(f)"),
                2 => "a::h<int>()".to_string(),
                3 => format!("a::{{impl#{i}}}::run()"),
                _ => format!("vtable for f{i}"),
            })
            .collect();
        for name in [
            "f",
            "h",
            "a::h",
            "g<1>",
            "g",
            "",
            "ns5::f",
            "impl$3::run",
            "x",
        ] {
            let mut each = Lookup::new(name);
            let mut once_each = Lookup::new(name);
            let mut ids = HashMap::default();
            for (i, n) in names.iter().enumerate() {
                each.offer(i as u64, n, || i);
                let id = *ids.entry(n).or_insert(i as u64);
                once_each.offer(id, n, || i);
            }
            let mut all = Lookup::new(name);
            // (Each name's address is where it is among them.)
            let numbered: Vec<(u64, &String)> = (0..).zip(&names).collect();
            all.offer_all(&numbered, |n| (n.0, n.1), |i| i);
            assert_eq!(all.all(), each.all(), "{name}");
            let mut by_name = Lookup::new(name);
            by_name.offer_names(&names, |n| n, |i| i);
            assert_eq!(by_name.all(), once_each.all(), "{name}");
        }
    }

    #[test]
    fn what_a_name_not_found_says() {
        let mut a: Lookup<'_, ()> = Lookup::new("f");
        assert_eq!(
            Lookup::<()>::new("f").take().unwrap_err().describe("datum"),
            "no datum named 'f'"
        );
        for i in 0..12 {
            a.offer(i, &format!("a{i}::f()"), || ());
        }
        let e = a.take().unwrap_err();
        assert_eq!(e.count, 12);
        let text = e.describe("function");
        assert!(
            text.starts_with("'f' could be any of 12: give more of its name:\n  a0::f()\n"),
            "{text}"
        );
        assert!(text.ends_with("\n  a9::f()\n  and 2 more"), "{text}");
    }
}

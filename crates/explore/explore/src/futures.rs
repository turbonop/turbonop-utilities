//! A Rust program's futures: the types of its async functions' and blocks'
//! state machines, by size, with what each holds over each wait.

use std::path::Path;

use serde::Serialize;
use turbonop_debuginfo::layout::{Layout, Part, PartKind, Selector, Variant};

use crate::rust::Rust;
use crate::{Error, Session};

/// Which futures.
#[derive(Clone, Copy, Debug)]
pub struct Request<'a> {
    /// The image.
    pub image: &'a Path,
    /// Its debug information, if it isn't to be found.
    pub debug: Option<&'a Path>,
    /// Only those whose names have this.
    pub filter: Option<&'a str>,
    /// How many to list, at most.
    pub limit: usize,
}

/// The futures.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Response {
    /// Whether there is any Rust in the program.
    pub rust: bool,
    /// How many there are.
    pub future_count: usize,
    /// Each one's type, by size: as many as were asked for.
    pub futures: Vec<Future>,
    /// Why it has none, if it is a .NET assembly.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub notes: Vec<String>,
}

/// The type of an async function's future, or an async block's.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Future {
    /// Its type's name: `shop::fetch::{async_fn_env#0}`.
    pub name: String,
    /// What it is of.
    pub kind: Kind,
    /// The crate of the function it is of, or in.
    #[serde(rename = "crate")]
    pub of_crate: Option<String>,
    /// Its size.
    pub size: u64,
    /// Where it is, if the debug information says.
    pub source: Option<String>,
    /// The line there.
    pub line: Option<u32>,
    /// The bytes that tell its state.
    pub discriminant_size: u64,
    /// The bytes no state uses.
    pub padding: u64,
    /// Its states, in the order it was compiled with: not yet run,
    /// finished, panicked, and one for each `.await`.
    pub states: Vec<State>,
}

/// What a future is of.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum Kind {
    /// An `async fn`.
    Function,
    /// An `async` block.
    Block,
    /// An `async` closure's call.
    Closure,
}

/// A state a future can be in.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct State {
    /// Its name, as the compiler gives it.
    pub name: String,
    /// Which it is.
    #[serde(flatten)]
    pub at: At,
    /// The bytes it has something in.
    pub size: u64,
    /// What it holds, the largest first.
    pub holds: Vec<Held>,
}

/// Where a future is in a state.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case", tag = "at", content = "wait")]
pub enum At {
    /// Its start: it holds its arguments.
    Start,
    /// A wait, by its number, from 0.
    Wait(u32),
    /// Its end: it returned, or panicked.
    End,
    /// One the debug information's name of doesn't say.
    Unknown,
}

/// Something a future holds.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Held {
    /// The variable's name; `__awaitee` is the future waited for.
    pub name: String,
    /// Its type.
    #[serde(rename = "type")]
    pub type_name: String,
    /// Where in the future it is.
    pub offset: u64,
    /// Its size.
    pub size: u64,
}

/// Finds a program's futures.
///
/// # Errors
///
/// An image that can't be read, or has no debug information (nothing else
/// says what its types are).
pub fn compute(session: &Session, request: &Request<'_>) -> Result<Response, Error> {
    let opened = session.open(request.image, request.debug)?;
    let program = opened.program()?;
    let rust = Rust::read(&program);
    session.check()?;
    let mut out = Response {
        rust: rust.crates.is_rust(),
        future_count: 0,
        futures: Vec::new(),
        notes: crate::managed::note(&program, crate::managed::RUST)
            .into_iter()
            .collect(),
    };
    if !out.rust {
        return Ok(out);
    }
    let layouts = program
        .debug
        .layouts()
        .map_err(|error| turbonop_program::Error::Format {
            path: opened.debug_path().to_path_buf(),
            error,
        })?;
    session.check()?;
    for l in layouts {
        let Some(kind) = kind(&l.name) else { continue };
        if request.filter.is_some_and(|t| !crate::has_text(&l.name, t)) {
            continue;
        }
        // (The parts are named one type at a time.)
        let l = program.debug.layout(l.ty).unwrap_or(l);
        let of_crate = rust.crates.owner(&l.name, None, None);
        let of_crate = of_crate.filter(|o| o.origin().is_some());
        // (rustc records line 0 of `<unknown>`, where it says nothing.)
        let place = program.debug.type_definition(l.ty).filter(|p| p.1 > 0);
        out.futures.push(Future {
            kind,
            of_crate: of_crate.map(|o| {
                rust.crates
                    .label_of(turbonop_size::sources::Source::Crates, &o)
            }),
            size: l.size,
            line: place.as_ref().map(|p| p.1),
            source: place.map(|p| p.0),
            discriminant_size: l
                .variant_parts
                .iter()
                .filter_map(|v| v.discriminant.as_ref())
                .map(|d| d.size)
                .sum(),
            padding: l.waste(),
            states: states(&l),
            name: l.name,
        });
    }
    out.futures
        .sort_by(|a, b| (b.size, &a.name).cmp(&(a.size, &b.name)));
    out.future_count = out.futures.len();
    out.futures.truncate(request.limit);
    Ok(out)
}

/// What the type `name` is the future of, if it is one: by its path's last
/// part (`shop::fetch::{async_fn_env#0}<u8>`), not by what is in its
/// arguments.
fn kind(name: &str) -> Option<Kind> {
    let mut depth = 0usize;
    let mut start = 0;
    let mut before = ' ';
    for (at, c) in name.char_indices() {
        match c {
            '<' => depth += 1,
            '>' if before != '-' => depth = depth.saturating_sub(1),
            ':' if depth == 0 => start = at + 1,
            // (A pointer to one, a tuple of them.)
            '&' | '*' | '(' | '[' if depth == 0 => return None,
            _ => {}
        }
        before = c;
    }
    let last = name[start..].strip_prefix('{')?;
    let (item, _) = last.split_once('#')?;
    Some(match item {
        "async_fn_env" => Kind::Function,
        "async_block_env" => Kind::Block,
        "async_closure_env" => Kind::Closure,
        _ => return None,
    })
}

/// The states of the future laid out as `l`.
fn states(l: &Layout) -> Vec<State> {
    let member = |p: &&Part| p.kind == PartKind::Member;
    let always: Vec<&Part> = l.parts.iter().filter(member).collect();
    let state = |v: &Variant| {
        let mut parts: Vec<&Part> = always.clone();
        parts.extend(v.parts.iter().filter(member));
        let mut spans: Vec<(u64, u64)> = parts
            .iter()
            .map(|p| (p.offset, p.offset.saturating_add(p.size)))
            .collect();
        spans.sort_unstable();
        let (mut size, mut end) = (0u64, 0u64);
        for (from, to) in spans {
            size = size.saturating_add(to.saturating_sub(from.max(end)));
            end = end.max(to);
        }
        parts.sort_by_key(|p| (std::cmp::Reverse(p.size), p.offset));
        State {
            at: at(&v.name, &v.selector),
            name: v.name.clone(),
            size,
            holds: parts
                .into_iter()
                .map(|p| Held {
                    name: p.name.clone(),
                    type_name: p.type_name.clone(),
                    offset: p.offset,
                    size: p.size,
                })
                .collect(),
        }
    };
    l.variant_parts
        .iter()
        .flat_map(|v| v.variants.iter().map(state))
        .collect()
}

/// Where a future is in the state `name`, which `selector` selects: a
/// coroutine's first three are its start, its return, and its panic, and
/// its waits follow.
fn at(name: &str, selector: &Selector) -> At {
    if let Some(n) = name.strip_prefix("Suspend").and_then(|n| n.parse().ok()) {
        return At::Wait(n);
    }
    match name {
        "Unresumed" => return At::Start,
        "Returned" | "Panicked" => return At::End,
        _ => {}
    }
    match selector {
        Selector::Values(ranges) => match ranges[..] {
            [r] if r.first == r.last => match r.first {
                0 => At::Start,
                1 | 2 => At::End,
                n => u32::try_from(n - 3).map_or(At::Unknown, At::Wait),
            },
            _ => At::Unknown,
        },
        _ => At::Unknown,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn futures_by_their_names() {
        for (name, of) in [
            ("shop::fetch::{async_fn_env#0}", Some(Kind::Function)),
            (
                "shop::fetch::{async_fn_env#0}<u8, a::B<c::D>>",
                Some(Kind::Function),
            ),
            (
                "a::f::{async_fn#0}::{async_block_env#12}",
                Some(Kind::Block),
            ),
            ("a::f::{async_closure_env#1}", Some(Kind::Closure)),
            ("a::f::{closure_env#1}", None),
            ("core::pin::Pin<&mut shop::fetch::{async_fn_env#0}>", None),
            ("&shop::fetch::{async_fn_env#0}", None),
            ("(shop::fetch::{async_fn_env#0}, u8)", None),
            ("a::{async_fn_env", None),
            ("é::", None),
            ("", None),
        ] {
            assert_eq!(kind(name), of, "{name}");
        }
    }

    /// (An older compiler names a state by its number alone.)
    #[test]
    fn states_by_name_and_number() {
        use turbonop_debuginfo::layout::DiscriminantRange;
        let is = |n| Selector::Values(vec![DiscriminantRange { first: n, last: n }]);
        assert_eq!(at("Suspend4", &Selector::Unrecorded), At::Wait(4));
        assert_eq!(at("Unresumed", &is(0)), At::Start);
        assert_eq!(at("Panicked", &is(2)), At::End);
        assert_eq!(at("0", &is(0)), At::Start);
        assert_eq!(at("5", &is(5)), At::Wait(2));
        assert_eq!(at("x", &is(u128::MAX)), At::Unknown);
        assert_eq!(at("x", &Selector::Otherwise), At::Unknown);
    }
}

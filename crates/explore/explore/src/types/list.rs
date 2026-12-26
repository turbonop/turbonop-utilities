//! Lists of types: all of them, a page of them, and by the code they own.

use std::collections::BTreeMap;

use serde::Serialize;
use turbonop_debuginfo::DebugInfo;
use turbonop_debuginfo::layout::Layout;

use super::catalog::Catalog;
use super::owned::{AllOwned, Code};
use crate::{Error, Session};

/// Types, of those a program has.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct List {
    /// How many there are.
    pub type_count: usize,
    /// How many have padding that isn't known.
    pub incomplete_count: usize,
    /// The bytes they all waste, one instance of each.
    pub waste: u64,
    /// How many the filter leaves.
    pub match_count: usize,
    /// The first of those that are listed.
    pub from: usize,
    /// As many as were asked for.
    pub types: Vec<Listed>,
    /// Why it lists none, if that is for want of a record of them; or why
    /// their sizes aren't known.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub notes: Vec<String>,
}

/// A type in a list. (See [`super::Layout`]'s members.)
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
#[allow(missing_docs)]
pub struct Listed {
    pub name: String,
    /// Its mangled (decorated) name, where that is known; a Rust type's as
    /// rustc spells it in a PDB, if that differs.
    pub mangled: Option<String>,
    /// None, if it isn't recorded.
    pub size: Option<u64>,
    pub is_union: bool,
    pub waste: u64,
    pub padding: u64,
    pub bit_padding: u64,
    pub incomplete: bool,
    /// The bytes of code it owns; none, if that wasn't asked for, or
    /// without the image. So the rest.
    pub code_size: Option<u64>,
    /// The bytes of data.
    pub data_size: Option<u64>,
    /// How many functions.
    pub function_count: Option<usize>,
}

/// The sum. (Sizes that a damaged file gives can be past what a number
/// holds.)
pub(super) fn total(sizes: impl Iterator<Item = u64>) -> u64 {
    sizes.fold(0, u64::saturating_add)
}

/// What is to be said if `all` has no types because `debug` records none, or
/// if it doesn't record how they are laid out.
fn unrecorded(debug: &DebugInfo<'_>, all: &Catalog) -> Option<String> {
    let layouts = crate::managed::LAYOUTS.of(debug).map(str::to_string);
    if debug.bytecode().is_some() || debug.bitcode().is_some() {
        return layouts;
    }
    (all.is_empty() && !debug.recorded().types)
        .then(|| "The debug information records no types: the program's aren't known.".to_string())
        .or_else(|| layouts.filter(|_| all.iter().any(|l| !(l.placed && l.sized))))
        .or_else(|| {
            let without =
                !all.is_empty() && !all.iter().any(|l| may_be_rust(&l.name)) && debug.has_rust();
            without.then(|| {
                "These are other languages' types: the debug information records none of the \
                 program's Rust code's (as with debug = \"line-tables-only\" in Cargo.toml)."
                    .to_string()
            })
        })
}

/// Whether a type of this name may be a Rust one: one in a crate, or made of
/// others (`&a::T`, `(u8, u8)`). Not what every program with the C and C++
/// runtimes has: `_iobuf`, `std::_Num_base`, `a_s::<unnamed-type-u>`.
fn may_be_rust(name: &str) -> bool {
    if name.starts_with(['&', '(', '*', '[']) {
        return !name.starts_with("(anonymous");
    }
    name.split_once("::").is_some_and(|(first, rest)| {
        first.starts_with(|c: char| c.is_ascii_lowercase())
            && first
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
            && first != "std"
            && !rest.starts_with('<')
    })
}

/// Which types a list has.
#[derive(Clone, Copy, Debug, Default)]
pub struct ListRequest<'a> {
    /// Only those whose name or mangled name has this (any case).
    pub filter: Option<&'a str>,
    /// Whether that is a regular expression.
    pub regex: bool,
    /// Their order.
    pub sort: Sort,
    /// Whether it is reversed: the smallest, or the last name, first.
    pub reverse: bool,
    /// Whether to say what code and data each owns.
    pub owned: bool,
    /// The first, of those the filter leaves.
    pub from: usize,
    /// How many, at most.
    pub limit: usize,
}

/// What types are ordered by (and then by name): sizes, the largest first.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[allow(missing_docs)]
pub enum Sort {
    #[default]
    Waste,
    Size,
    /// The code each owns.
    Code,
    Name,
    Mangled,
}

pub(super) fn list(
    session: &Session,
    debug: &DebugInfo<'_>,
    all: &Catalog,
    code: &Code<'_>,
    request: &ListRequest<'_>,
) -> Result<List, Error> {
    // (What each owns, if there is an image; the list without, else.)
    let owned = match request.owned || request.sort == Sort::Code {
        false => None,
        true => match code.get(session, all) {
            Err(Error::Cancelled) => return Err(Error::Cancelled),
            found => found.ok(),
        },
    };
    let owns = |i: usize| {
        owned
            .as_ref()
            .and_then(|o| o.0.get(i))
            .and_then(Option::as_ref)
    };
    let mut kept = filtered(all, request)?;
    let by = |key: &dyn Fn(usize) -> u64, kept: &mut Vec<usize>| {
        kept.sort_by_key(|&i| (std::cmp::Reverse(key(i)), all.rank[i]));
    };
    match request.sort {
        // (By name already: the catalog's order.)
        Sort::Name => {}
        Sort::Size => by(&|i| all[i].size, &mut kept),
        Sort::Waste => by(&|i| all[i].waste(), &mut kept),
        Sort::Code => by(&|i| owns(i).map_or(0, |t| t.code_size), &mut kept),
        Sort::Mangled => kept.sort_by(|&a, &b| {
            all.mangled[a]
                .cmp(&all.mangled[b])
                .then(all.rank[a].cmp(&all.rank[b]))
        }),
    }
    if request.reverse {
        kept.reverse();
    }
    let from = request.from.min(kept.len());
    let row = |&i: &usize| {
        let l = &all[i];
        let mine = owned.as_ref().map(|_| owns(i));
        Listed {
            name: l.name.clone(),
            mangled: all.mangled[i].clone(),
            size: l.sized.then_some(l.size),
            is_union: l.union,
            waste: l.waste(),
            padding: l.padding,
            bit_padding: l.bit_padding,
            incomplete: l.incomplete,
            code_size: mine.map(|o| o.map_or(0, |o| o.code_size)),
            data_size: mine.map(|o| o.map_or(0, |o| o.data_size)),
            function_count: mine.map(|o| o.map_or(0, |o| o.function_count)),
        }
    };
    Ok(List {
        type_count: all.len(),
        incomplete_count: all.iter().filter(|l| l.incomplete).count(),
        waste: total(all.iter().map(Layout::waste)),
        match_count: kept.len(),
        from,
        types: kept[from..].iter().take(request.limit).map(row).collect(),
        notes: unrecorded(debug, all).into_iter().collect(),
    })
}

/// The indexes of the types a list's filter leaves, by name.
fn filtered(all: &Catalog, request: &ListRequest<'_>) -> Result<Vec<usize>, Error> {
    let order = all.by_name.iter().map(|&i| i as usize);
    let Some(filter) = request.filter.map(str::trim).filter(|f| !f.is_empty()) else {
        return Ok(order.collect());
    };
    let either = |has: &dyn Fn(&str) -> bool| {
        order
            .filter(|&i| has(&all[i].name) || all.mangled[i].as_deref().is_some_and(has))
            .collect()
    };
    if request.regex {
        let re = regex::RegexBuilder::new(filter)
            .case_insensitive(true)
            .build()
            .map_err(|e| Error::Request(format!("--filter: {e}")))?;
        return Ok(either(&|s| re.is_match(s)));
    }
    let needle = filter.to_lowercase();
    // (A Rust type as rustc spells it in a PDB finds it in its own
    // spelling, all there is in DWARF.)
    let respelled = turbonop_demangle::rust::debugger::type_name(filter)
        .map(|n| n.to_lowercase())
        .filter(|n| *n != needle);
    let has_text = |s: &str, needle: &str| {
        // (ASCII names, the usual: no allocation.)
        if s.is_ascii() && needle.is_ascii() {
            s.as_bytes()
                .windows(needle.len())
                .any(|w| w.eq_ignore_ascii_case(needle.as_bytes()))
        } else {
            s.to_lowercase().contains(needle)
        }
    };
    Ok(either(&|s| {
        has_text(s, &needle) || respelled.as_deref().is_some_and(|n| has_text(s, n))
    }))
}

/// The types (or templates) that own code or data, the most first.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ByCode {
    /// How many there are.
    pub type_count: usize,
    /// The bytes of code they own.
    pub code_size: u64,
    /// The bytes of data.
    pub data_size: u64,
    /// As many as were asked for.
    pub types: Vec<TypeCode>,
}

/// What a type, or a template's instantiations together, own.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TypeCode {
    /// The type's name; a template's, its arguments left out (`Box<>`).
    pub name: String,
    /// Bytes of code.
    pub code_size: u64,
    /// Bytes of data.
    pub data_size: u64,
    /// How many functions.
    pub function_count: usize,
    /// How many instantiations, if templates were asked for.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub instance_count: Option<usize>,
}

pub(super) fn by_code(all: &Catalog, owned: &AllOwned, templates: bool, limit: usize) -> ByCode {
    let each = all
        .iter()
        .zip(&owned.0)
        .filter_map(|(l, o)| Some((l, o.as_ref()?)));
    let mut rows: Vec<TypeCode> = if templates {
        let mut families: BTreeMap<String, TypeCode> = BTreeMap::new();
        for (l, o) in each {
            let family = turbonop_program_model::templates::template_family(&l.name)
                .unwrap_or_else(|| l.name.clone());
            let f = families.entry(family).or_default();
            f.code_size = f.code_size.saturating_add(o.code_size);
            f.data_size = f.data_size.saturating_add(o.data_size);
            f.function_count += o.function_count;
            f.instance_count = Some(f.instance_count.unwrap_or(0) + 1);
        }
        let named = |(name, f)| TypeCode { name, ..f };
        families.into_iter().map(named).collect()
    } else {
        each.map(|(l, o)| TypeCode {
            name: l.name.clone(),
            code_size: o.code_size,
            data_size: o.data_size,
            function_count: o.function_count,
            instance_count: None,
        })
        .collect()
    };
    let both = |t: &TypeCode| t.code_size.saturating_add(t.data_size);
    rows.sort_by(|a, b| both(b).cmp(&both(a)).then_with(|| a.name.cmp(&b.name)));
    let (types, code, data) = (
        rows.len(),
        total(rows.iter().map(|r| r.code_size)),
        total(rows.iter().map(|r| r.data_size)),
    );
    rows.truncate(limit);
    ByCode {
        type_count: types,
        code_size: code,
        data_size: data,
        types: rows,
    }
}

#[cfg(test)]
mod tests {
    use super::may_be_rust;

    #[test]
    fn names_that_may_be_rust() {
        for name in [
            "core::fmt::Arguments",
            "&dyn a::T",
            "(u8, u32)",
            "a_b2::T<u8>",
        ] {
            assert!(may_be_rust(name), "{name}");
        }
        for name in [
            "_iobuf",
            "std::_Num_base",
            "mi_page_flags_s::<unnamed-type-x>",
            "EHExceptionRecord::EHParameters",
            "__crt_stdio::state",
            "(anonymous union)",
            "",
        ] {
            assert!(!may_be_rust(name), "{name}");
        }
    }
}

//! Lists of types: all of them, a page of them, and by the code they own.

use std::collections::BTreeMap;

use serde::ser::SerializeTuple;
use serde::{Serialize, Serializer};
use turbonop_debuginfo::DebugInfo;
use turbonop_debuginfo::layout::Layout;

use super::catalog::Catalog;
use super::names::mangled;
use super::owned::{AllOwned, Code};
use crate::{Error, Session};

/// Types, the most wasteful first.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct List {
    /// How many there are.
    pub types: usize,
    /// How many have padding that isn't known.
    pub incomplete: usize,
    /// The bytes they all waste, one instance of each.
    pub waste: u64,
    /// As many as were asked for.
    pub list: Vec<Listed>,
    /// Why it lists none, if that is for want of a record of them.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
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
    pub size: u64,
    pub union: bool,
    pub waste: u64,
    pub padding: u64,
    pub bit_padding: u64,
    pub incomplete: bool,
}

/// The sum. (Sizes that a damaged file gives can be past what a number
/// holds.)
pub(super) fn total(sizes: impl Iterator<Item = u64>) -> u64 {
    sizes.fold(0, u64::saturating_add)
}

/// What is to be said if `all` has no types because `debug` records none.
fn unrecorded(debug: &DebugInfo<'_>, all: &Catalog) -> Option<String> {
    (all.is_empty() && !debug.recorded().types)
        .then(|| "The debug information records no types: the program's aren't known.".to_string())
}

pub(super) fn list(debug: &DebugInfo<'_>, all: &Catalog, limit: usize) -> List {
    List {
        note: unrecorded(debug, all),
        types: all.len(),
        incomplete: all.iter().filter(|l| l.incomplete).count(),
        waste: total(all.iter().map(Layout::waste)),
        list: all
            .iter()
            .take(limit)
            .map(|l| Listed {
                name: l.name.clone(),
                mangled: mangled(l),
                size: l.size,
                union: l.union,
                waste: l.waste(),
                padding: l.padding,
                bit_padding: l.bit_padding,
                incomplete: l.incomplete,
            })
            .collect(),
    }
}

/// Which types a page has.
#[derive(Clone, Copy, Debug, Default)]
pub struct PageRequest<'a> {
    /// Only those whose name or mangled name has this (any case).
    pub filter: Option<&'a str>,
    /// Whether that is a regular expression.
    pub regex: bool,
    /// Their order.
    pub sort: Sort,
    /// Whether it is reversed: the largest, or the last, first.
    pub descending: bool,
    /// The first, of those the filter leaves.
    pub from: usize,
    /// How many, at most.
    pub limit: usize,
}

/// What types are ordered by (and then by name).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[allow(missing_docs)]
pub enum Sort {
    #[default]
    Name,
    Mangled,
    Size,
    Waste,
    /// The code each owns.
    Code,
}

/// A page of the types, for a viewer.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Page {
    /// How many types there are.
    pub types: usize,
    /// The bytes they all waste, one instance of each.
    pub waste: u64,
    /// How many the filter leaves.
    pub matched: usize,
    /// The first of those that the page has.
    pub from: usize,
    /// The page's.
    pub list: Vec<Row>,
    /// Why it lists none, if that is for want of a record of them.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
}

/// A type in a page. (Serialized as an array of its members, in their
/// order: a viewer asks for many.)
#[derive(Clone, Debug, PartialEq, Eq)]
#[allow(missing_docs)]
pub struct Row {
    pub name: String,
    pub mangled: Option<String>,
    pub size: u64,
    pub waste: u64,
    pub union: bool,
    pub incomplete: bool,
    /// The bytes of code it owns; none, without the image. So the rest.
    pub code: Option<u64>,
    /// The bytes of data.
    pub data: Option<u64>,
    /// How many functions.
    pub functions: Option<usize>,
}

impl Serialize for Row {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut row = serializer.serialize_tuple(9)?;
        row.serialize_element(&self.name)?;
        row.serialize_element(&self.mangled)?;
        row.serialize_element(&self.size)?;
        row.serialize_element(&self.waste)?;
        row.serialize_element(&self.union)?;
        row.serialize_element(&self.incomplete)?;
        row.serialize_element(&self.code)?;
        row.serialize_element(&self.data)?;
        row.serialize_element(&self.functions)?;
        row.end()
    }
}

pub(super) fn page(
    session: &Session,
    debug: &DebugInfo<'_>,
    all: &Catalog,
    code: &Code<'_>,
    request: &PageRequest<'_>,
) -> Result<Page, Error> {
    // (What each owns, if there is an image; the page without, else.)
    let owned = match code.get(session, all) {
        Err(Error::Cancelled) => return Err(Error::Cancelled),
        found => found.ok(),
    };
    let owns = |i: usize| {
        owned
            .as_ref()
            .and_then(|o| o.0.get(i))
            .and_then(Option::as_ref)
    };
    let mut kept = filtered(all, request)?;
    let by = |key: &dyn Fn(usize) -> u64, kept: &mut Vec<usize>| {
        kept.sort_by_key(|&i| (key(i), all.rank[i]));
    };
    match request.sort {
        // (By name already: the catalog's order.)
        Sort::Name => {}
        Sort::Size => by(&|i| all[i].size, &mut kept),
        Sort::Waste => by(&|i| all[i].waste(), &mut kept),
        Sort::Code => by(&|i| owns(i).map_or(0, |t| t.code), &mut kept),
        Sort::Mangled => kept.sort_by(|&a, &b| {
            all.mangled[a]
                .cmp(&all.mangled[b])
                .then(all.rank[a].cmp(&all.rank[b]))
        }),
    }
    if request.descending {
        kept.reverse();
    }
    let from = request.from.min(kept.len());
    let row = |&i: &usize| {
        let l = &all[i];
        let mine = owned.as_ref().map(|_| owns(i));
        Row {
            name: l.name.clone(),
            mangled: all.mangled[i].clone(),
            size: l.size,
            waste: l.waste(),
            union: l.union,
            incomplete: l.incomplete,
            code: mine.map(|o| o.map_or(0, |o| o.code)),
            data: mine.map(|o| o.map_or(0, |o| o.data)),
            functions: mine.map(|o| o.map_or(0, |o| o.functions)),
        }
    };
    Ok(Page {
        types: all.len(),
        waste: total(all.iter().map(Layout::waste)),
        matched: kept.len(),
        from,
        list: kept[from..].iter().take(request.limit).map(row).collect(),
        note: unrecorded(debug, all),
    })
}

/// The indexes of the types a page's filter leaves, by name.
fn filtered(all: &Catalog, request: &PageRequest<'_>) -> Result<Vec<usize>, Error> {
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
pub struct ByCode {
    /// How many there are.
    pub types: usize,
    /// The bytes of code they own.
    pub code: u64,
    /// The bytes of data.
    pub data: u64,
    /// As many as were asked for.
    pub list: Vec<TypeCode>,
}

/// What a type, or a template's instantiations together, own.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct TypeCode {
    /// The type's name; a template's, its arguments left out (`Box<>`).
    pub name: String,
    /// Bytes of code.
    pub code: u64,
    /// Bytes of data.
    pub data: u64,
    /// How many functions.
    pub functions: usize,
    /// How many instantiations, if templates were asked for.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub instances: Option<usize>,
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
            f.code = f.code.saturating_add(o.code);
            f.data = f.data.saturating_add(o.data);
            f.functions += o.functions;
            f.instances = Some(f.instances.unwrap_or(0) + 1);
        }
        let named = |(name, f)| TypeCode { name, ..f };
        families.into_iter().map(named).collect()
    } else {
        each.map(|(l, o)| TypeCode {
            name: l.name.clone(),
            code: o.code,
            data: o.data,
            functions: o.functions,
            instances: None,
        })
        .collect()
    };
    let both = |t: &TypeCode| t.code.saturating_add(t.data);
    rows.sort_by(|a, b| both(b).cmp(&both(a)).then_with(|| a.name.cmp(&b.name)));
    let (types, code, data) = (
        rows.len(),
        total(rows.iter().map(|r| r.code)),
        total(rows.iter().map(|r| r.data)),
    );
    rows.truncate(limit);
    ByCode {
        types,
        code,
        data,
        list: rows,
    }
}

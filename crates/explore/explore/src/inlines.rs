//! An image's code by the functions inlined into it.

use std::collections::HashMap;
use std::path::Path;

use serde::Serialize;
use turbonop_debuginfo::{InlineSite, exclusive_sizes_by_index};
use turbonop_program_model::symbols::{Symbol, SymbolKind};

use crate::session::unrecorded;
use crate::{Error, Session, pick};

/// Which image, and how much to list.
#[derive(Clone, Copy, Debug)]
pub struct Request<'a> {
    /// The image.
    pub image: &'a Path,
    /// Its debug information, if it isn't to be found.
    pub debug: Option<&'a Path>,
    /// How many to list, at most.
    pub limit: usize,
}

/// The functions inlined, by the bytes their copies take.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Response {
    /// How many copies there are, of them all.
    pub sites: usize,
    /// How many functions were inlined.
    pub inlinees: usize,
    /// The bytes of all the copies.
    pub bytes: u64,
    /// The functions, the most bytes first, to the limit.
    pub list: Vec<Inlinee>,
    /// Why it lists none, if that is for want of a record of them.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
}

/// A function that was inlined.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Inlinee {
    /// Its name.
    pub name: String,
    /// The bytes of its copies: their own code, not that of functions
    /// inlined into them.
    pub bytes: u64,
    /// How many copies there are.
    pub copies: usize,
    /// How many functions they are in.
    pub functions: usize,
}

/// One inlined function's copies.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Copies {
    /// Its name.
    pub inlinee: String,
    /// The bytes of its copies.
    pub bytes: u64,
    /// How many functions they are in.
    pub function_count: usize,
    /// Those functions, the most bytes first, to the limit.
    pub functions: Vec<Host>,
}

/// A function that another was inlined into.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Host {
    /// Its name, or its address if it has none.
    pub function: String,
    /// The bytes of the copies in it.
    pub bytes: u64,
    /// How many copies are in it.
    pub copies: usize,
}

/// The functions inlined into an image's code.
///
/// # Errors
///
/// An image that can't be read, or has no debug information.
pub fn compute(session: &Session, request: &Request<'_>) -> Result<Response, Error> {
    let opened = session.open(request.image, request.debug)?;
    let program = opened.program()?;
    let found = program
        .debug
        .inline_sites()
        .map_err(Error::unread(&opened))?;
    session.check()?;
    let sites = with_sizes(&found.sites);
    let mut list = by_inlinee(&sites, &found.inlinees);
    let (inlinees, bytes) = (list.len(), list.iter().map(|i| i.bytes).sum());
    list.truncate(request.limit);
    let note = (inlinees == 0)
        .then(|| {
            unrecorded(
                &opened,
                program.debug.recorded().functions,
                "inlined functions",
            )
        })
        .flatten();
    Ok(Response {
        sites: sites.len(),
        inlinees,
        bytes,
        list,
        note,
    })
}

/// The copies of the inlined function `name` names (its name, or a regular
/// expression that matches just one).
///
/// # Errors
///
/// As [`compute`]'s; [`Error::NotFound`], if `name` names none, or several.
pub fn copies(session: &Session, request: &Request<'_>, name: &str) -> Result<Copies, Error> {
    let opened = session.open(request.image, request.debug)?;
    let program = opened.program()?;
    let symbols = program.symbols()?;
    let found = program
        .debug
        .inline_sites()
        .map_err(Error::unread(&opened))?;
    session.check()?;
    let names = &found.inlinees;
    let sites = with_sizes(&found.sites);
    let inlined = sites
        .iter()
        .filter_map(|(s, _)| names.get(s.inlinee as usize).map(String::as_str));
    let name = pick(inlined, name, "inlined function")?;
    let names_of = function_names(symbols);
    let mut per: HashMap<u64, (u64, usize)> = HashMap::new();
    for (s, own) in &sites {
        if names.get(s.inlinee as usize).is_some_and(|n| n == name) {
            let e = per.entry(s.function).or_default();
            e.0 += own;
            e.1 += 1;
        }
    }
    let mut functions: Vec<Host> = per
        .into_iter()
        .map(|(f, (bytes, copies))| Host {
            function: names_of
                .get(&f)
                .map_or_else(|| format!("{f:#x}"), |n| (*n).to_string()),
            bytes,
            copies,
        })
        .collect();
    functions.sort_by(|a, b| {
        b.bytes
            .cmp(&a.bytes)
            .then_with(|| a.function.cmp(&b.function))
    });
    let (function_count, bytes) = (functions.len(), functions.iter().map(|f| f.bytes).sum());
    functions.truncate(request.limit);
    Ok(Copies {
        inlinee: name.to_string(),
        bytes,
        function_count,
        functions,
    })
}

/// Each site with the bytes of its own code. (Those folded with others
/// are left out: they count once.)
fn with_sizes(sites: &[InlineSite]) -> Vec<(&InlineSite, u64)> {
    sites
        .iter()
        .zip(exclusive_sizes_by_index(sites))
        .filter_map(|(s, own)| Some((s, own?)))
        .collect()
}

fn by_inlinee(sites: &[(&InlineSite, u64)], names: &[String]) -> Vec<Inlinee> {
    // Inlinees by name (DWARF's are by their origins, several to a name:
    // one's from each compile unit): each index as its name's first.
    let mut first: HashMap<&str, u32> = HashMap::new();
    let canonical: Vec<u32> = names
        .iter()
        .enumerate()
        .map(|(i, n)| {
            *first
                .entry(n.as_str())
                .or_insert(u32::try_from(i).unwrap_or(u32::MAX))
        })
        .collect();
    let canon = |i: u32| canonical.get(i as usize).copied().unwrap_or(i);
    // The sites by inlinee and function, sorted on every core, then
    // counted.
    let mut keyed: Vec<(u32, u64, u64)> = sites
        .iter()
        .map(|(s, own)| (canon(s.inlinee), s.function, *own))
        .collect();
    turbonop_par::sort_by(&mut keyed, |a, b| (a.0, a.1).cmp(&(b.0, b.1)));
    let mut out: Vec<Inlinee> = Vec::new();
    for (k, &(inlinee, function, own)) in keyed.iter().enumerate() {
        let new_function = k == 0 || keyed[k - 1].0 != inlinee || keyed[k - 1].1 != function;
        let same = k > 0 && keyed[k - 1].0 == inlinee;
        if !same {
            out.push(Inlinee {
                name: names.get(inlinee as usize).cloned().unwrap_or_default(),
                bytes: 0,
                copies: 0,
                functions: 0,
            });
        }
        if let Some(e) = out.last_mut() {
            e.bytes += own;
            e.copies += 1;
            e.functions += usize::from(new_function);
        }
    }
    out.sort_by(|a, b| b.bytes.cmp(&a.bytes).then_with(|| a.name.cmp(&b.name)));
    out
}

/// A function's name by its address, from the symbols.
fn function_names(syms: &[Symbol]) -> HashMap<u64, &str> {
    let mut out = HashMap::new();
    for s in syms
        .iter()
        .filter(|s| matches!(s.kind, SymbolKind::Function | SymbolKind::PrimaryBlock))
    {
        out.entry(s.addr).or_insert(s.name.as_str());
    }
    out
}

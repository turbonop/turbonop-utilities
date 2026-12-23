//! An image's code by the functions inlined into it; and one such
//! function's copies: which functions they are in, and where each is.

use std::cmp::Reverse;
use std::collections::HashMap;
use std::collections::hash_map::Entry;
use std::path::Path;

use serde::Serialize;
use turbonop_debuginfo::{InlineSite, InlineSites, exclusive_sizes_by_index};
use turbonop_image::ImageView as _;
use turbonop_program::Program;
use turbonop_program_model::lookup::Lookup;
use turbonop_program_model::symbols::{Symbol, SymbolKind};

use crate::session::unrecorded;
use crate::{Address, Error, Session, pick};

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
    /// The bytes of its copies: their own code, not that of functions
    /// inlined into them.
    pub bytes: u64,
    /// How many copies there are.
    pub copies: usize,
    /// How many functions they are in.
    pub function_count: usize,
    /// Those functions, the most bytes first, to the limit.
    pub functions: Vec<Host>,
    /// The copies, the most bytes first, to the limit.
    pub sites: Vec<Site>,
}

/// One copy of an inlined function: a call of it that was replaced by its
/// code.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Site {
    /// The function it is in: its name, or its address if it has none.
    pub function: String,
    /// The inlined function whose code it is directly in, if it isn't the
    /// function's own.
    pub through: Option<String>,
    /// Where its code starts, as the image has it, if it has any.
    pub address: Option<Address>,
    /// Its own bytes.
    pub bytes: u64,
    /// Its bytes, with those of the functions inlined into it.
    pub whole: u64,
    /// How many separate ranges its code is in.
    pub ranges: usize,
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

/// The copies of the inlined function `name` names (its name; or less of
/// it, or a regular expression, if just one's answers to that).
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
    let name = match named(&found, name).as_slice() {
        [one] => *one,
        _ => pick(with_copies(&found), name, "inlined function").map_err(|e| {
            let recorded = program.debug.recorded().functions;
            let why = unrecorded(&opened, recorded, "inlined functions");
            why.map_or(e, Error::NotFound)
        })?,
    };
    Ok(copies_of(&program, symbols, &found, name, request.limit))
}

/// The names of the functions that have copies: a name for each copy.
fn with_copies(found: &InlineSites) -> impl Iterator<Item = &str> + Clone {
    let names = &found.inlinees;
    let name = |s: &InlineSite| names.get(s.inlinee as usize).map(String::as_str);
    found.sites.iter().filter_map(name)
}

/// The functions with copies that answer to `name`, as a symbol does (see
/// [`turbonop_program_model::lookup`]): one, or each it could be.
pub(crate) fn named<'f>(found: &'f InlineSites, name: &str) -> Vec<&'f str> {
    let mut ids: HashMap<&str, u64> = HashMap::new();
    let mut lookup = Lookup::new(name);
    for n in with_copies(found) {
        let next = ids.len() as u64;
        if let Entry::Vacant(new) = ids.entry(n) {
            new.insert(next);
            lookup.offer(next, n, || n);
        }
    }
    lookup.all()
}

/// The copies of the function `found` names `name`, exactly.
pub(crate) fn copies_of(
    program: &Program<'_>,
    symbols: &[Symbol],
    found: &InlineSites,
    name: &str,
    limit: usize,
) -> Copies {
    let names = &found.inlinees;
    let names_of = function_names(symbols);
    let function = |f: u64| {
        names_of.get(&f).map_or_else(
            || format!("{:#x}", program.image.shown_address(f)),
            |n| (*n).to_string(),
        )
    };
    let sites = with_sizes(&found.sites);
    let mine: Vec<(&InlineSite, u64)> = sites
        .iter()
        .filter(|(s, _)| names.get(s.inlinee as usize).is_some_and(|n| n == name))
        .copied()
        .collect();
    let mut per: HashMap<u64, (u64, usize)> = HashMap::new();
    for (s, own) in &mine {
        let e = per.entry(s.function).or_default();
        e.0 += own;
        e.1 += 1;
    }
    let around = Around::new(&sites, &per);
    let mut functions: Vec<Host> = per
        .into_iter()
        .map(|(f, (bytes, copies))| Host {
            function: function(f),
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
    functions.truncate(limit);
    let copies = mine.len();
    let start = |s: &InlineSite| s.ranges.first().map(|r| r.0);
    let mut list = mine;
    list.sort_by_key(|&(s, own)| (Reverse(own), Reverse(s.size()), s.function, start(s)));
    list.truncate(limit);
    let list = list.into_iter().map(|(s, own)| Site {
        function: function(s.function),
        through: around
            .inlinee(s)
            .and_then(|i| names.get(i as usize).cloned()),
        address: start(s).map(|a| Address(program.image.shown_address(a))),
        bytes: own,
        whole: s.size(),
        ranges: s.ranges.len(),
    });
    Copies {
        inlinee: name.to_string(),
        bytes,
        copies,
        function_count,
        functions,
        sites: list.collect(),
    }
}

/// The inlined code in some functions, to find what a copy is in.
pub(crate) struct Around {
    /// Each range of each copy: its function, how deep it is, where it
    /// starts and ends, and what is inlined there. In order.
    ranges: Vec<(u64, u32, u64, u64, u32)>,
}

impl Around {
    /// That of `sites` in `functions`.
    pub(crate) fn new<V>(sites: &[(&InlineSite, u64)], functions: &HashMap<u64, V>) -> Self {
        let mut ranges: Vec<(u64, u32, u64, u64, u32)> = sites
            .iter()
            .filter(|(s, _)| functions.contains_key(&s.function))
            .flat_map(|(s, _)| {
                let range = |&(at, size): &(u64, u64)| {
                    (s.function, s.depth, at, at.saturating_add(size), s.inlinee)
                };
                s.ranges.iter().map(range)
            })
            .collect();
        turbonop_par::sort_by(&mut ranges, Ord::cmp);
        Around { ranges }
    }

    /// The function inlined at the place `site`'s own copy is directly in,
    /// if it is in inlined code.
    pub(crate) fn inlinee(&self, site: &InlineSite) -> Option<u32> {
        let depth = site.depth.checked_sub(1)?;
        let (at, _) = *site.ranges.first()?;
        let after = (site.function, depth, at, u64::MAX, u32::MAX);
        let before = self.ranges.partition_point(|r| *r <= after);
        let r = self.ranges.get(before.checked_sub(1)?)?;
        // (Copies of one depth don't overlap.)
        (r.0 == site.function && r.1 == depth && at < r.3).then_some(r.4)
    }
}

/// Each site with the bytes of its own code. (Those folded with others
/// are left out: they count once.)
pub(crate) fn with_sizes(sites: &[InlineSite]) -> Vec<(&InlineSite, u64)> {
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
pub(crate) fn function_names(syms: &[Symbol]) -> HashMap<u64, &str> {
    let mut out = HashMap::new();
    for s in syms
        .iter()
        .filter(|s| matches!(s.kind, SymbolKind::Function | SymbolKind::PrimaryBlock))
    {
        out.entry(s.addr).or_insert(s.name.as_str());
    }
    out
}

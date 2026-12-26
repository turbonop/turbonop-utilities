//! An image's code by the functions inlined into it; and one such
//! function's copies: which functions they are in, and where each is.

use std::cmp::Reverse;
use std::collections::HashMap;
use std::path::Path;
use std::sync::Arc;

use serde::Serialize;
use turbonop_debuginfo::{InlineSite, InlineSites, exclusive_order};
use turbonop_image::ImageView as _;
use turbonop_program::{Opened, Program, cache};
use turbonop_program_model::lookup::Lookup;
use turbonop_program_model::symbols::{Symbol, SymbolKind};

use crate::session::unrecorded;
use crate::{Address, Error, Session, managed, pick};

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
#[serde(rename_all = "camelCase")]
pub struct Response {
    /// How many copies there are, of them all.
    pub site_count: usize,
    /// How many functions were inlined.
    pub inlinee_count: usize,
    /// The bytes of all the copies.
    pub size: u64,
    /// The functions, the most bytes first (or, of those whose bytes aren't
    /// recorded, those in the most functions), to the limit.
    pub inlinees: Vec<Inlinee>,
    /// That all it has is which functions were inlined into which: a copy
    /// is then one or more, somewhere in a function, and the sizes are 0.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub unplaced: bool,
    /// Why it lists none, if that is for want of a record of them.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub notes: Vec<String>,
}

/// A function that was inlined.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Inlinee {
    /// Its name.
    pub name: String,
    /// The bytes of its copies: their own code, not that of functions
    /// inlined into them.
    pub size: u64,
    /// How many copies there are.
    pub copy_count: usize,
    /// How many functions they are in.
    pub function_count: usize,
}

/// One inlined function's copies.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Copies {
    /// Its name.
    pub inlinee: String,
    /// The bytes of its copies: their own code, not that of functions
    /// inlined into them.
    pub size: u64,
    /// How many copies there are.
    pub copy_count: usize,
    /// How many functions they are in.
    pub function_count: usize,
    /// Those functions, the most bytes first, to the limit.
    pub functions: Vec<Host>,
    /// The copies, the most bytes first, to the limit: none, if where they
    /// are isn't recorded.
    pub sites: Vec<Site>,
    /// That all it has is which functions were inlined into which: a copy
    /// is then one or more, somewhere in a function, and the sizes are 0.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub unplaced: bool,
}

/// One copy of an inlined function: a call of it that was replaced by its
/// code.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Site {
    /// The function it is in: its name, or its address if it has none.
    pub function: String,
    /// The inlined function whose code it is directly in, if it isn't the
    /// function's own.
    pub through: Option<String>,
    /// Where its code starts, as the image has it, if it has any.
    pub address: Option<Address>,
    /// Its own bytes.
    pub size: u64,
    /// Its bytes, with those of the functions inlined into it.
    pub whole_size: u64,
    /// How many separate ranges its code is in.
    pub range_count: usize,
}

/// A function that another was inlined into.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Host {
    /// Its name, or its address if it has none.
    pub function: String,
    /// The bytes of the copies in it.
    pub size: u64,
    /// How many copies are in it.
    pub copy_count: usize,
    /// If it is the first of so many instances of a generic function, and
    /// which of them has the copies isn't recorded.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub instance_count: Option<u32>,
}

/// Whether the debug information says what was inlined. (Names alone, a .NET
/// program's compiled ahead of time, don't.)
fn records(opened: &Opened, program: &Program<'_>) -> bool {
    opened.missing_debug().is_none() && program.debug.recorded().functions
}

/// The functions inlined into an image's code.
///
/// # Errors
///
/// An image that can't be read, or has no debug information.
pub fn compute(session: &Session, request: &Request<'_>) -> Result<Response, Error> {
    let opened = session.open(request.image, request.debug)?;
    let program = opened.program()?;
    let inlined = Inlined::read(&program)?;
    session.check()?;
    let all = &inlined.list;
    let notes =
        if let Some(note) = managed::note(&program, managed::inlines(&program, !all.is_empty())) {
            vec![note]
        } else if all.is_empty() {
            let recorded = records(&opened, &program);
            unrecorded(&opened, recorded, "inlined functions")
        } else {
            Vec::new()
        };
    Ok(Response {
        site_count: inlined.own.len(),
        inlinee_count: all.len(),
        size: all.iter().map(|i| i.size).sum(),
        inlinees: all.iter().take(request.limit).cloned().collect(),
        unplaced: inlined.found.unplaced.is_some(),
        notes,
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
    let inlined = Inlined::read(&program)?;
    session.check()?;
    let name = match inlined.answering(name).as_slice() {
        [one] => *one,
        _ => pick(inlined.names(), name, "inlined function").map_err(|e| {
            // (Of those there are, it is none, or several.)
            if inlined.found.unplaced.is_some() && !inlined.list.is_empty() {
                return e;
            }
            let recorded = records(&opened, &program);
            let why = unrecorded(&opened, recorded, "inlined functions");
            managed::note(&program, managed::inlines(&program, false))
                .or_else(|| why.into_iter().next())
                .map_or(e, Error::NotFound)
        })?,
    };
    Ok(inlined.copies_of(&program, symbols, name, request.limit))
}

/// A program's inline sites, with what questions about them start from:
/// each copy's own bytes, and the copies by name.
#[derive(Debug, Default)]
pub(crate) struct Inlined {
    found: Arc<InlineSites>,
    /// The copies that count (of those folded together, one), by index
    /// into the sites, with the bytes of their own; by the function they
    /// are in.
    own: Vec<(u32, u64)>,
    /// The name of each function with sites: its first index among the
    /// inlinees. (DWARF's are by their origins, several to a name: one's
    /// from each compile unit.)
    names: Vec<u32>,
    /// Indexes into `own` by name (as `names` has them), in order.
    by_name: Vec<(u32, u32)>,
    /// The functions, the most bytes first.
    list: Vec<Inlinee>,
}

impl Inlined {
    /// `program`'s: kept (see [`cache`]), or read.
    pub(crate) fn read(program: &Program<'_>) -> Result<Arc<Self>, Error> {
        let build = || Ok::<_, Error>(Self::new(program.inline_sites()?));
        cache::remember(&program.files(), program.slice, "inlined functions", build)
    }

    fn new(found: Arc<InlineSites>) -> Self {
        let mut first: HashMap<&str, u32> = HashMap::new();
        let canonical: Vec<u32> = found
            .inlinees
            .iter()
            .zip(0..)
            .map(|(n, i)| *first.entry(n.as_str()).or_insert(i))
            .collect();
        let canon = |s: &InlineSite| canonical.get(s.inlinee as usize).copied();
        let mut named = vec![false; found.inlinees.len()];
        let mut names = Vec::new();
        for i in found.sites.iter().filter_map(canon) {
            if !std::mem::replace(&mut named[i as usize], true) {
                names.push(i);
            }
        }
        let (kept, own) = exclusive_order(&found.sites);
        let own: Vec<(u32, u64)> = kept.into_iter().zip(own).collect();
        // The copies by name and function, sorted on every core, then
        // counted.
        let site = |o: u32| &found.sites[own[o as usize].0 as usize];
        let mut keyed: Vec<(u32, u64, u32)> = (0..)
            .take(own.len())
            .filter_map(|o| Some((canon(site(o))?, site(o).function, o)))
            .collect();
        turbonop_par::sort_by(&mut keyed, Ord::cmp);
        let mut list: Vec<Inlinee> = Vec::new();
        for of_one in keyed.chunk_by(|a, b| a.0 == b.0) {
            list.push(Inlinee {
                name: found.inlinees[of_one[0].0 as usize].clone(),
                size: of_one.iter().map(|k| own[k.2 as usize].1).sum(),
                copy_count: of_one.len(),
                function_count: of_one.chunk_by(|a, b| a.1 == b.1).count(),
            });
        }
        turbonop_par::sort_by(&mut list, |a, b| {
            let functions = |i: &Inlinee| match found.unplaced {
                Some(_) => i.function_count,
                None => 0,
            };
            (b.size, functions(b))
                .cmp(&(a.size, functions(a)))
                .then_with(|| a.name.cmp(&b.name))
        });
        let by_name = keyed.into_iter().map(|(name, _, o)| (name, o)).collect();
        Self {
            own,
            names,
            by_name,
            list,
            found,
        }
    }

    /// The sites themselves.
    pub(crate) fn found(&self) -> &InlineSites {
        &self.found
    }

    /// The copies that count, with the bytes of their own, as the debug
    /// information has them in order.
    pub(crate) fn copies(&self) -> Vec<(&InlineSite, u64)> {
        let mut all = self.own.clone();
        turbonop_par::sort_by(&mut all, Ord::cmp);
        all.into_iter().map(|o| self.copy(o)).collect()
    }

    /// The copies in the function at `function`.
    pub(crate) fn within(&self, function: u64) -> impl Iterator<Item = (&InlineSite, u64)> {
        let function = self
            .instances(function)
            .map_or(function, |(first, _)| first);
        let of = |o: &(u32, u64)| self.copy(*o).0.function;
        let start = self.own.partition_point(|o| of(o) < function);
        let end = self.own.partition_point(|o| of(o) <= function);
        self.own[start..end].iter().map(|o| self.copy(*o))
    }

    /// If the function at `function` is one of several instances, and which
    /// of them something is inlined into isn't recorded: the first, whose
    /// it is said to be, and how many they are.
    pub(crate) fn instances(&self, function: u64) -> Option<(u64, u32)> {
        let known = self.found.unplaced.as_ref()?;
        known.instances.get(&function).copied()
    }

    fn copy(&self, (site, own): (u32, u64)) -> (&InlineSite, u64) {
        (&self.found.sites[site as usize], own)
    }

    /// The names of the functions that have copies.
    fn names(&self) -> impl Iterator<Item = &str> + Clone {
        let name = |&i: &u32| self.found.inlinees[i as usize].as_str();
        self.names.iter().map(name)
    }

    /// The functions with copies that answer to `name`, as a symbol does
    /// (see [`turbonop_program_model::lookup`]): one, or each it could be.
    pub(crate) fn answering(&self, name: &str) -> Vec<&str> {
        let mut lookup = Lookup::new(name);
        let names = &self.found.inlinees;
        let name = |&i: &u32| names[i as usize].as_str();
        lookup.offer_all(
            &self.names,
            |i| (u64::from(*i), names[*i as usize].as_str()),
            |i| name(&self.names[i]),
        );
        lookup.all()
    }

    /// The copies of the function named `name`, exactly.
    pub(crate) fn copies_of(
        &self,
        program: &Program<'_>,
        symbols: &[Symbol],
        name: &str,
        limit: usize,
    ) -> Copies {
        let names = &self.found.inlinees;
        let this = self.names.iter().find(|&&i| names[i as usize] == name);
        let mine = this.map_or(&[][..], |this| {
            let start = self.by_name.partition_point(|n| n.0 < *this);
            let end = self.by_name.partition_point(|n| n.0 <= *this);
            &self.by_name[start..end]
        });
        let mine: Vec<(&InlineSite, u64)> = mine
            .iter()
            .map(|&(_, o)| self.copy(self.own[o as usize]))
            .collect();
        let mut per: HashMap<u64, (u64, usize)> = HashMap::new();
        for (s, own) in &mine {
            let e = per.entry(s.function).or_default();
            e.0 += own;
            e.1 += 1;
        }
        let names_of = function_names(symbols, |f| per.contains_key(&f));
        let function = |f: u64| {
            names_of.get(&f).map_or_else(
                || format!("{:#x}", program.image.shown_address(f)),
                |n| (*n).to_string(),
            )
        };
        let around = Around::new(per.keys().flat_map(|f| self.within(*f)));
        let mut functions: Vec<Host> = per
            .into_iter()
            .map(|(f, (bytes, copies))| Host {
                function: function(f),
                size: bytes,
                copy_count: copies,
                instance_count: self.instances(f).map(|(_, count)| count),
            })
            .collect();
        functions.sort_by(|a, b| {
            b.size
                .cmp(&a.size)
                .then_with(|| a.function.cmp(&b.function))
        });
        let (function_count, bytes) = (functions.len(), functions.iter().map(|f| f.size).sum());
        functions.truncate(limit);
        let copies = mine.len();
        let unplaced = self.found.unplaced.is_some();
        let start = |s: &InlineSite| s.ranges.first().map(|r| r.0);
        let mut list = if unplaced { Vec::new() } else { mine };
        list.sort_by_key(|&(s, own)| (Reverse(own), Reverse(s.size()), s.function, start(s)));
        list.truncate(limit);
        let list = list.into_iter().map(|(s, own)| Site {
            function: function(s.function),
            through: around
                .inlinee(s)
                .and_then(|i| names.get(i as usize).cloned()),
            address: start(s).map(|a| Address(program.image.shown_address(a))),
            size: own,
            whole_size: s.size(),
            range_count: s.ranges.len(),
        });
        Copies {
            inlinee: name.to_string(),
            size: bytes,
            copy_count: copies,
            function_count,
            functions,
            sites: list.collect(),
            unplaced,
        }
    }
}

/// The inlined code in some functions, to find what a copy is in.
pub(crate) struct Around {
    /// Each range of each copy: its function, how deep it is, where it
    /// starts and ends, and what is inlined there. In order.
    ranges: Vec<(u64, u32, u64, u64, u32)>,
}

impl Around {
    /// That of `sites`: all there are in some functions.
    pub(crate) fn new<'s>(sites: impl Iterator<Item = (&'s InlineSite, u64)>) -> Self {
        let mut ranges: Vec<(u64, u32, u64, u64, u32)> = sites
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

/// The names of the functions at the addresses that are `wanted`, from the
/// symbols.
pub(crate) fn function_names(
    symbols: &[Symbol],
    wanted: impl Fn(u64) -> bool,
) -> HashMap<u64, &str> {
    let mut out = HashMap::new();
    for s in symbols
        .iter()
        .filter(|s| {
            matches!(
                s.kind,
                SymbolKind::Function | SymbolKind::PrimaryBlock | SymbolKind::NativeCode
            )
        })
        .filter(|s| wanted(s.addr))
    {
        out.entry(s.addr).or_insert(s.name.as_str());
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A function two modules have, folded into one, has two records of
    /// each function inlined into it: of one copy.
    #[test]
    fn folded_copies_count_once() {
        let site = |inlinee, function, at, compiland, depth| InlineSite {
            inlinee,
            function,
            ranges: vec![(at, 8)],
            compiland,
            depth,
        };
        let sites = vec![
            site(0, 0x100, 0x104, 0, 0),
            site(2, 0x200, 0x208, 0, 0),
            site(0, 0x100, 0x104, 1, 0),
            site(1, 0x200, 0x20A, 0, 0),
        ];
        let names = ["f", "g", "f"].map(String::from).to_vec();
        let inlined = Inlined::new(Arc::new(InlineSites {
            inlinees: names,
            params: vec![None; 3],
            sites,
            unplaced: None,
            only_named: Vec::new(),
        }));
        assert_eq!(inlined.within(0x100).count(), 1);
        assert_eq!(inlined.within(0x200).count(), 2);
        assert_eq!(inlined.within(0x180).count(), 0);
        assert_eq!(inlined.answering("f"), ["f"]);
        let f = &inlined.list[0];
        assert_eq!(
            (f.name.as_str(), f.copy_count, f.function_count),
            ("f", 2, 2)
        );
    }

    /// Of what is recorded without its places, those in the most functions
    /// are first; and of a generic function's instances, each has what any
    /// of them may.
    #[test]
    fn without_places() {
        let site = |inlinee, function| InlineSite {
            inlinee,
            function,
            ranges: Vec::new(),
            compiland: 0,
            depth: 0,
        };
        let instances = [0x200, 0x300].map(|at| (at, (0x200, 2)));
        let inlined = Inlined::new(Arc::new(InlineSites {
            inlinees: ["a", "b"].map(String::from).to_vec(),
            params: vec![None; 2],
            sites: vec![site(0, 0x100), site(1, 0x100), site(1, 0x200)],
            only_named: Vec::new(),
            unplaced: Some(turbonop_debuginfo::Unplaced {
                instances: instances.into_iter().collect(),
            }),
        }));
        let names: Vec<&str> = inlined.list.iter().map(|i| i.name.as_str()).collect();
        assert_eq!(names, ["b", "a"]);
        assert_eq!(inlined.within(0x100).count(), 2);
        assert_eq!(inlined.within(0x200).count(), 1);
        assert_eq!(inlined.within(0x300).count(), 1);
        assert_eq!(inlined.instances(0x300), Some((0x200, 2)));
        assert_eq!(inlined.instances(0x100), None);
    }
}

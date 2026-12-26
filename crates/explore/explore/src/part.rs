//! One part of an image: a library, an object (a compiland: an object file,
//! or a compile unit), a section, or a COFF group. How large it is and
//! where, what it holds or is made of, its symbols, and what it was built
//! with. Or its share of a section or group; or it in two builds, compared
//! ([`compare`]).

pub mod compare;

use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use serde::Serialize;
use turbonop_image::{AnyImage, ImageView as _};
use turbonop_program_model::libraries::{self, with_libraries};
use turbonop_program_model::symbols::Symbol;
use turbonop_program_model::{Model, NO_GROUP, Piece, Range, Size, range};
use turbonop_size::describe;

use crate::size::{Named, named};
use crate::{Address, Error, Session};

/// Which part.
#[derive(Clone, Copy, Debug)]
pub struct Request<'a> {
    /// The image.
    pub image: &'a Path,
    /// Its debug information, if it isn't to be found.
    pub debug: Option<&'a Path>,
    /// The part's name; or its file's, without the directory; or text only
    /// its name has.
    pub name: &'a str,
    /// What it is (`None`: whichever has that name).
    pub kind: Option<Kind>,
    /// Only its share of a section or COFF group (it is an object or a
    /// library then).
    pub within: Option<Within<'a>>,
    /// How many of each list to give, at most.
    pub limit: usize,
}

/// The section or COFF group a share is of.
#[derive(Clone, Copy, Debug)]
pub struct Within<'a> {
    /// Its name.
    pub name: &'a str,
    /// Which it is (`None`: a section, if one has that name).
    pub kind: Option<Kind>,
}

impl Request<'_> {
    /// What the part may be.
    fn kinds(&self) -> Result<Vec<Kind>, Error> {
        Ok(match (self.kind, self.within) {
            (Some(kind @ (Kind::Section | Kind::Group)), Some(_)) => {
                return Err(Error::Request(format!(
                    "a {} has no share of a section: an object or a library does",
                    kind.name()
                )));
            }
            (Some(kind), _) => vec![kind],
            (None, Some(_)) => vec![Kind::Object, Kind::Library],
            (None, None) => Kind::ALL.to_vec(),
        })
    }

    /// What the section or group of a share may be.
    fn places(&self) -> Result<Vec<Kind>, Error> {
        Ok(match self.within.and_then(|w| w.kind) {
            Some(kind @ (Kind::Object | Kind::Library)) => {
                return Err(Error::Request(format!(
                    "a share is of a section or a group, not of a {}",
                    kind.name()
                )));
            }
            Some(kind) => vec![kind],
            None => vec![Kind::Section, Kind::Group],
        })
    }
}

/// What a part is.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum Kind {
    /// A section.
    Section,
    /// A COFF group (a PE image's).
    Group,
    /// An object file, or a compile unit.
    Object,
    /// A library.
    Library,
}

impl Kind {
    /// All of them, in the order a name is looked for among them.
    pub const ALL: [Kind; 4] = [Kind::Section, Kind::Group, Kind::Object, Kind::Library];

    /// Its name.
    pub fn name(self) -> &'static str {
        match self {
            Kind::Section => "section",
            Kind::Group => "group",
            Kind::Object => "object",
            Kind::Library => "library",
        }
    }
}

/// A part of an image.
#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Response {
    /// That no debug information was found, and what the answer rests on
    /// instead, if so.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub notes: Vec<String>,
    /// What it is.
    pub kind: Kind,
    /// Its name.
    pub name: String,
    /// What else has exactly that name.
    pub also: Vec<Kind>,
    /// What its size, symbols, and all else here are only a share of, if one
    /// was asked for.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub within: Option<Share>,
    /// What it holds, if it is a section or group whose name says.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub description: Option<&'static str>,
    /// Where it starts, if it is a section or a group.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub address: Option<Address>,
    /// Its size.
    #[serde(flatten)]
    pub size: Size,
    /// The size of all the image's sections.
    pub of: Size,
    /// How much of it is known to be some object's (all of an object).
    pub attributed: Size,
    /// How much of its memory its symbols cover.
    pub named_size: u64,
    /// The sections it is in, each with how much of it is there.
    pub sections: Vec<Place>,
    /// The COFF groups it is in; a section's own, in order.
    pub groups: Vec<Place>,
    /// The libraries it is of, or made of, by how much of it is theirs.
    pub libraries: Vec<Named>,
    /// How many there are.
    pub library_count: usize,
    /// Its objects, likewise.
    pub objects: Vec<Named>,
    /// How many there are.
    pub object_count: usize,
    /// Its symbols, the largest in the file first.
    pub symbols: Vec<PartSymbol>,
    /// How many there are.
    pub symbol_count: usize,
    /// What its objects were built with, if it is an object or library:
    /// each different way, that of the most objects first.
    pub builds: Vec<Build>,
    /// How many there are.
    pub build_count: usize,
}

/// The section or group that what a [`Response`] says is only there of.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Share {
    /// What it is.
    pub kind: Kind,
    /// Its name.
    pub name: String,
    /// What it holds, if its name says.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub description: Option<&'static str>,
    /// The size of all of it.
    #[serde(flatten)]
    pub size: Size,
    /// The size of all of the part, there and elsewhere.
    pub part_total: Size,
}

/// A section or group, and how much of a part is there.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Place {
    /// Its name.
    pub name: String,
    /// What it holds, if its name says.
    pub description: Option<&'static str>,
    /// How much of the part is there.
    #[serde(flatten)]
    pub size: Size,
}

/// A symbol of a part.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PartSymbol {
    /// Its name.
    pub name: String,
    /// Its kind (`function`).
    pub kind: &'static str,
    /// Its address, as the image has it.
    pub address: Address,
    /// Its size (none, if it is folded into another).
    #[serde(flatten)]
    pub size: Size,
    /// Whether it is folded into another, whose bytes it shares.
    pub folded: bool,
    /// The object it is from, if known, and the part isn't one.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub compiland: Option<String>,
}

/// How objects were built. (What isn't recorded is `None`.)
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Build {
    /// The compiler, as it names itself.
    pub compiler: Option<String>,
    /// The source language.
    pub language: Option<String>,
    /// How many objects were built so.
    pub object_count: usize,
    /// An object's source file.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source: Option<String>,
    /// The directory an object was compiled in.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub directory: Option<String>,
    /// The compiler's arguments for an object.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub arguments: Option<Vec<String>>,
}

/// What of the model is a part: those of its kind with its name. (Compile
/// units often share one: every crate has a `lib.rs`.)
struct Part<'m> {
    model: &'m Model,
    kind: Kind,
    indexes: BTreeSet<u32>,
    /// Those of the debug information's compilands it is, or has, by their
    /// own indexes: a PE image's model has only those that contribute.
    modules: BTreeSet<u32>,
}

impl Part<'_> {
    /// Whether it is an object or a library: what comes from files.
    fn is_file(&self) -> bool {
        matches!(self.kind, Kind::Object | Kind::Library)
    }

    /// Its size as the image's tables have it, if it is a section or a group.
    fn extent(&self) -> Size {
        let sum = |sizes: &mut dyn Iterator<Item = Size>| sizes.fold(Size::default(), |a, s| a + s);
        match self.kind {
            Kind::Section => sum(&mut chosen(self, &self.model.sections).map(|s| s.size)),
            Kind::Group => sum(&mut chosen(self, &self.model.groups).map(|g| g.size)),
            Kind::Object | Kind::Library => Size::default(),
        }
    }

    fn has(&self, index: u32) -> bool {
        self.indexes.contains(&index)
    }

    fn has_compiland(&self, compiland: u32) -> bool {
        match self.kind {
            Kind::Object => self.has(compiland),
            Kind::Library => {
                let c = self.model.compilands.get(compiland as usize);
                c.is_some_and(|c| self.has(c.library))
            }
            Kind::Section | Kind::Group => false,
        }
    }

    fn has_piece(&self, piece: &Piece) -> bool {
        match self.kind {
            Kind::Section => self.has(piece.section),
            Kind::Group => piece.group != NO_GROUP && self.has(piece.group),
            Kind::Object | Kind::Library => self.has_compiland(piece.compiland),
        }
    }

    /// [`libraries::note`], of its own objects.
    fn libraries_note(&self, format: turbonop_image::Format) -> Option<String> {
        let its = (0u32..).zip(&self.model.compilands);
        let its = its.filter(|(i, _)| self.has_compiland(*i));
        let known: Vec<libraries::Known> = its.map(|(_, c)| c.library_known).collect();
        libraries::note(&known, format)
    }

    /// The addresses it takes, if it is a section or a group (sorted).
    fn extents(&self) -> Vec<Range> {
        let mut out: Vec<Range> = match self.kind {
            Kind::Section => (self.indexes.iter())
                .filter_map(|&i| self.model.sections.get(i as usize))
                .map(|s| Range::new(s.addr, s.size.vm.max(s.size.file), s.size.file == 0))
                .collect(),
            Kind::Group => (self.indexes.iter())
                .filter_map(|&i| self.model.groups.get(i as usize))
                .map(|g| Range::new(g.addr, g.extent(), g.zero_fill()))
                .collect(),
            Kind::Object | Kind::Library => Vec::new(),
        };
        out.sort_by_key(|r| r.addr);
        out
    }

    /// Whether `symbol`'s bytes are its; or, of one folded into another,
    /// whether it is of its objects (or at its addresses).
    fn has_symbol(&self, symbol: &Symbol, extents: &[Range]) -> bool {
        match self.kind {
            Kind::Section | Kind::Group => within(extents, symbol.addr),
            Kind::Object | Kind::Library => match piece_of(self.model, symbol) {
                Some(p) => self.has_compiland(p.compiland),
                None => symbol.compiland.is_some_and(|c| self.modules.contains(&c)),
            },
        }
    }
}

/// What is asked about: a part, or its share of a section or group.
struct Asked<'m> {
    part: Part<'m>,
    /// The section or group, and its name.
    place: Option<(Part<'m>, String)>,
}

impl Asked<'_> {
    /// Whether `piece`'s bytes are of what is asked about.
    fn has_piece(&self, piece: &Piece) -> bool {
        self.part.has_piece(piece) && (self.place.as_ref()).is_none_or(|(w, _)| w.has_piece(piece))
    }

    /// The share, if it is one.
    fn share(&self, format: turbonop_image::Format) -> Option<Share> {
        let model = self.part.model;
        self.place.as_ref().map(|(w, name)| Share {
            kind: w.kind,
            name: name.clone(),
            description: match w.kind {
                Kind::Section => describe::section(format, name),
                _ => describe::group(name),
            },
            size: w.extent(),
            part_total: (model.totals(|p| self.part.has_piece(p).then_some(())))
                .remove(&())
                .unwrap_or_default()
                .size,
        })
    }

    /// The sections an object or library has bytes in.
    fn sections(&self) -> Vec<Named> {
        let is_file = self.part.is_file();
        let model = self.part.model;
        named(
            model.totals(|p| (is_file && self.has_piece(p)).then_some(p.section)),
            |s| s.file,
            |i| model.sections.get(i as usize).map(|s| s.name.as_str()),
        )
    }

    /// The COFF groups of a section; or those an object or library has bytes in.
    fn groups(&self) -> Vec<Named> {
        let model = self.part.model;
        // (A section's are all of them, whole: some of a group may be no object's.)
        match self.part.kind {
            Kind::Section => (self.part.indexes.iter())
                .flat_map(|&i| model.section_groups(i))
                .map(|(_, g)| Named {
                    name: g.name.clone(),
                    size: g.size,
                    likely: false,
                    possible: false,
                })
                .collect(),
            Kind::Group => Vec::new(),
            Kind::Object | Kind::Library => named(
                model.totals(|p| (self.has_piece(p) && p.group != NO_GROUP).then_some(p.group)),
                |s| s.file,
                |i| model.groups.get(i as usize).map(|g| g.name.as_str()),
            ),
        }
    }

    /// The libraries it is from.
    fn libraries(&self) -> Vec<Named> {
        let model = self.part.model;
        let mut libraries = by_name(model.totals(|p| {
            (self.part.kind != Kind::Library && self.has_piece(p))
                .then(|| library(model, p.compiland))?
        }));
        for l in &mut libraries {
            let of = (0u32..).zip(&model.compilands);
            let of = of.filter(|(i, _)| library(model, *i) == Some(&l.name));
            for (_, c) in of {
                l.likely |= c.library_known.certainty() == "likely";
                l.possible |= c.library_known.certainty() == "possible";
            }
            l.likely &= !l.possible;
        }
        libraries
    }

    /// The objects it is from.
    fn objects(&self) -> Vec<Named> {
        let model = self.part.model;
        by_name(model.totals(|p| {
            let c = (self.part.kind != Kind::Object && self.has_piece(p))
                .then(|| compiland(model, p.compiland))?;
            c.filter(|c| !c.is_empty())
        }))
    }

    /// `found`, the part's symbols, as they are shown: the largest first.
    fn symbols(
        &self,
        image: &AnyImage<'_>,
        compilands: &[turbonop_debuginfo::Compiland],
        found: &[&Symbol],
    ) -> Vec<PartSymbol> {
        let model = self.part.model;
        let mut shown: Vec<PartSymbol> = found
            .iter()
            .map(|s| PartSymbol {
                name: s.name.clone(),
                kind: s.kind.label(),
                address: Address(image.shown_address(s.addr)),
                size: s.size,
                folded: s.folded,
                compiland: (self.part.kind != Kind::Object)
                    .then(|| match piece_of(model, s) {
                        Some(p) => compiland(model, p.compiland),
                        None => (compilands.get(s.compiland? as usize)).map(|c| c.name.as_str()),
                    })
                    .flatten()
                    .filter(|c| !c.is_empty())
                    .map(str::to_string),
            })
            .collect();
        shown.sort_by(|a, b| {
            let rank = |s: &PartSymbol| Reverse((s.size.file, s.size.vm));
            (rank(a), &a.name, a.address).cmp(&(rank(b), &b.name, b.address))
        });
        shown
    }
}

/// Whose bytes `symbol` is. (Not a folded one's, whose bytes are another's:
/// it is from the compiland that describes it.)
fn piece_of<'m>(model: &'m Model, symbol: &Symbol) -> Option<&'m Piece> {
    let there = crate::about::piece_at(model, symbol.addr);
    there.filter(|_| !symbol.folded || symbol.compiland.is_none())
}

/// Whether `address` is in one of `ranges` (sorted, and apart).
fn within(ranges: &[Range], address: u64) -> bool {
    let i = ranges.partition_point(|r| r.addr <= address);
    i.checked_sub(1)
        .is_some_and(|i| address - ranges[i].addr < ranges[i].len)
}

/// How many bytes are both in `a` and in `b` (each sorted, and its ranges
/// apart).
fn common(a: &[Range], b: &[Range]) -> u64 {
    let (mut i, mut j, mut sum) = (0, 0, 0u64);
    while let (Some(x), Some(y)) = (a.get(i), b.get(j)) {
        let shared = x.end().min(y.end()).saturating_sub(x.addr.max(y.addr));
        sum = sum.saturating_add(shared);
        if x.end() <= y.end() {
            i += 1;
        } else {
            j += 1;
        }
    }
    sum
}

/// `ranges`, sorted and merged where they touch or overlap, whether the
/// file has them or not.
fn merged(ranges: impl Iterator<Item = Range>) -> Vec<Range> {
    let mut all: Vec<Range> = ranges.map(|r| Range::new(r.addr, r.len, false)).collect();
    range::coalesce(&mut all, 0);
    all
}

/// Finds a part of an image, and what is known of it.
///
/// # Errors
///
/// If the image or its debug information can't be read, if no part (or no
/// one part) has the name, if a share is asked for of what isn't an object
/// or library, or `session` was cancelled.
pub fn compute(session: &Session, request: &Request<'_>) -> Result<Response, Error> {
    examine(session, request, Match::Text)?.map_err(|missing| Error::NotFound(missing.message))
}

/// How freely a name is taken.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Match {
    /// Whole, or as its file's name.
    Name,
    /// Or as text only its name has.
    Text,
}

/// Why no part is the one named.
#[derive(Debug)]
struct Missing {
    /// Whether the name could be any of several.
    several: bool,
    message: String,
}

/// [`compute`], but that a part isn't there is an answer too.
fn examine(
    session: &Session,
    request: &Request<'_>,
    by: Match,
) -> Result<Result<Response, Missing>, Error> {
    let kinds = request.kinds()?;
    let places = request.places()?;
    let opened = session.open_or_infer(request.image, request.debug)?;
    let program = opened.program()?;
    let model = program.model()?;
    session.check()?;
    let format = program.image.format();
    let compilands = program.debug.compilands().unwrap_or_default();
    let compilands = with_libraries(compilands, model);
    let (mut part, name, also) = match find(model, &compilands, request.name, &kinds, by) {
        Ok(found) => found,
        // (A library's name may be right, and which there are not known.)
        Err(mut missing) => {
            if kinds.contains(&Kind::Library)
                && !missing.several
                && let Some(note) = libraries::note(&model.libraries_known(), format)
            {
                missing.message = format!("{} ({note})", missing.message);
            }
            return Ok(Err(missing));
        }
    };
    let place = match request
        .within
        .map(|w| find(model, &[], w.name, &places, by))
    {
        None => None,
        Some(Ok((place, name, _))) => Some((place, name)),
        Some(Err(missing)) => return Ok(Err(missing)),
    };
    let place_extents = place.as_ref().map(|(p, _)| p.extents());
    // (As the model has them: see `turbonop_program_model::builder::Identity`.)
    let any_case = program.image.pe().is_some() && program.debug.clr().is_none();
    part.modules = modules_of(part.kind, &name, &compilands, any_case);
    let extents = part.extents();
    let is_file = part.is_file();
    let asked = Asked { part, place };
    let part = &asked.part;

    // Its bytes, and whose or where they are.
    let its = model
        .totals(|p| asked.has_piece(p).then_some(()))
        .remove(&());
    let its = its.unwrap_or_default();
    let sum = |sizes: &mut dyn Iterator<Item = Size>| sizes.fold(Size::default(), |a, s| a + s);
    let size = match part.kind {
        Kind::Section | Kind::Group => part.extent(),
        Kind::Object | Kind::Library => its.size,
    };
    let share = asked.share(format);
    let place = |describe: &dyn Fn(&str) -> Option<&'static str>, all: Vec<Named>| {
        let one = |n: Named| Place {
            description: describe(&n.name),
            name: n.name,
            size: n.size,
        };
        all.into_iter().map(one).collect::<Vec<Place>>()
    };
    let mut libraries = asked.libraries();
    let mut objects = asked.objects();

    // Its symbols, and how much of it they name.
    let symbols = program.symbols()?;
    session.check()?;
    let found: Vec<&Symbol> = (symbols.iter())
        .filter(|s| part.has_symbol(s, &extents))
        .filter(|s| place_extents.as_ref().is_none_or(|e| within(e, s.addr)))
        .collect();
    let covered = merged(
        (found.iter())
            .filter(|s| !s.folded)
            .map(|s| Range::new(s.addr, s.size.vm.max(s.size.file), false)),
    );
    let own = if is_file {
        merged(its.ranges.iter().copied())
    } else {
        merged(extents.iter().copied())
    };
    let mut shown = asked.symbols(&program.image, &compilands, &found);

    // (Of all of it, not of a share.)
    let mut builds = match is_file && share.is_none() {
        true => builds(part, &program.debug.compile_options().unwrap_or_default()),
        false => Vec::new(),
    };
    let limit = match request.limit {
        0 => usize::MAX,
        n => n,
    };
    let (library_count, object_count) = (libraries.len(), objects.len());
    let (symbol_count, build_count) = (shown.len(), builds.len());
    libraries.truncate(limit);
    objects.truncate(limit);
    shown.truncate(limit);
    builds.truncate(limit);
    let mut notes = crate::session::notes_of_sizes(&opened);
    if is_file {
        // (How its libraries are known, if not by the linker's own word.)
        notes.extend(part.libraries_note(format));
    }
    Ok(Ok(Response {
        notes,
        kind: part.kind,
        description: match part.kind {
            Kind::Section => describe::section(format, &name),
            Kind::Group => describe::group(&name),
            Kind::Object | Kind::Library => None,
        },
        name,
        also,
        within: share,
        address: extents
            .first()
            .map(|r| Address(program.image.shown_address(r.addr))),
        size,
        of: sum(&mut model.sections.iter().map(|s| s.size)),
        attributed: its.size,
        named_size: common(&own, &covered),
        sections: place(&|n| describe::section(format, n), asked.sections()),
        groups: place(&describe::group, asked.groups()),
        libraries,
        library_count,
        objects,
        object_count,
        symbols: shown,
        symbol_count,
        builds,
        build_count,
    }))
}

/// Those of `compilands` that a part of `kind` that is `name` is, or has.
/// (`any_case`: whatever its letters' case.)
fn modules_of(
    kind: Kind,
    name: &str,
    compilands: &[turbonop_debuginfo::Compiland],
    any_case: bool,
) -> BTreeSet<u32> {
    (0u32..)
        .zip(compilands)
        .filter(|(_, c)| {
            let is = |n: &str| n == name || (any_case && n.eq_ignore_ascii_case(name));
            match kind {
                Kind::Object => is(&c.name),
                Kind::Library => is(&c.library),
                Kind::Section | Kind::Group => false,
            }
        })
        .map(|(i, _)| i)
        .collect()
}

/// Those of `all` that are `part`.
fn chosen<'a, T>(part: &'a Part<'_>, all: &'a [T]) -> impl Iterator<Item = &'a T> {
    part.indexes.iter().filter_map(|&i| all.get(i as usize))
}

/// The name of a compiland, if there is one of that index.
fn compiland(model: &Model, index: u32) -> Option<&str> {
    model
        .compilands
        .get(index as usize)
        .map(|c| c.name.as_str())
}

/// The name of a compiland's library, if it has one. (A PDB has an object
/// linked by itself be its own library, which is no library.)
pub(crate) fn library(model: &Model, compiland: u32) -> Option<&str> {
    let c = model.compilands.get(compiland as usize)?;
    let l = model.libraries.get(c.library as usize)?;
    Some(l.name.as_str()).filter(|n| !n.is_empty() && *n != c.name)
}

/// Each of `totals`, the largest in the file first.
fn by_name(totals: BTreeMap<&str, turbonop_program_model::Totals>) -> Vec<Named> {
    let mut all: Vec<Named> = totals
        .into_iter()
        .map(|(name, t)| Named {
            name: name.to_string(),
            size: t.size,
            likely: false,
            possible: false,
        })
        .collect();
    all.sort_by_key(|n| Reverse((n.size.file, n.size.vm)));
    all
}

/// The different ways `part`'s objects were built: an object's in full, a
/// library's by their compilers and languages.
fn builds(part: &Part<'_>, options: &[turbonop_debuginfo::CompileOptions]) -> Vec<Build> {
    let said = |s: &str| Some(s.trim().to_string()).filter(|s| !s.is_empty());
    let whole = part.kind == Kind::Object;
    let mut count: BTreeMap<Build, usize> = BTreeMap::new();
    for (i, o) in (0u32..).zip(options) {
        if !part.modules.contains(&i) {
            continue;
        }
        let build = Build {
            compiler: said(&o.compiler),
            language: said(&o.language),
            object_count: 0,
            source: said(&o.source).filter(|_| whole),
            directory: said(&o.directory).filter(|_| whole),
            arguments: o.args.clone().filter(|_| whole),
        };
        *count.entry(build).or_default() += 1;
    }
    let mut out: Vec<Build> = count
        .into_iter()
        .map(|(b, objects)| Build {
            object_count: objects,
            ..b
        })
        .collect();
    out.sort_by_key(|b| Reverse(b.object_count));
    out
}

/// The file's name of a path, in lower case.
fn last(path: &str) -> String {
    let name = path.rsplit(['/', '\\']).next().unwrap_or(path);
    name.to_lowercase()
}

/// A section's name without the number that tells it from others of the same
/// name (`.text (2)`).
fn unnumbered(name: &str) -> &str {
    name.strip_suffix(')')
        .and_then(|rest| rest.rsplit_once(" ("))
        .filter(|(_, n)| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()))
        .map_or(name, |(name, _)| name)
}

/// The part of one of `kinds` that `name` names, and its whole name; and
/// what else has just that.
fn find<'m>(
    model: &'m Model,
    compilands: &[turbonop_debuginfo::Compiland],
    name: &str,
    kinds: &[Kind],
    by: Match,
) -> Result<(Part<'m>, String, Vec<Kind>), Missing> {
    // (An object has a section of one name for each COMDAT, which the model
    // numbers: they are one part, unless one's number is given.)
    let whole = unnumbered(name) == name;
    let section = |s: &'m turbonop_program_model::Section| match whole {
        true => unnumbered(&s.name),
        false => s.name.as_str(),
    };
    let names = |kind| -> Vec<&'m str> {
        match kind {
            Kind::Section => model.sections.iter().map(section).collect(),
            Kind::Group => model.groups.iter().map(|g| g.name.as_str()).collect(),
            Kind::Object => model.compilands.iter().map(|c| c.name.as_str()).collect(),
            Kind::Library => {
                let mut names = vec![""; model.libraries.len()];
                for i in (0u32..).take(model.compilands.len()) {
                    if let Some(name) = library(model, i)
                        && let Some(slot) = names.get_mut(model.library_of(i) as usize)
                    {
                        *slot = name;
                    }
                }
                names
            }
        }
    };
    let all: Vec<(Kind, Vec<&str>)> = Kind::ALL
        .into_iter()
        .filter(|k| kinds.contains(k))
        .map(|k| (k, names(k)))
        .collect();
    let given = name;
    let text = given.to_lowercase();
    // As it is; its file's name; and what has it in its name.
    type Same<'a> = &'a dyn Fn(&str) -> bool;
    let ways: [Same<'_>; 3] = [&|n| n == given, &|n| last(n) == text, &|n| {
        n.to_lowercase().contains(&text)
    }];
    let ways = match by {
        Match::Name => &ways[..2],
        Match::Text => &ways[..],
    };
    let mut several: Vec<(Kind, &str)> = Vec::new();
    for same in ways {
        let found: BTreeSet<(Kind, &str)> = all
            .iter()
            .flat_map(|(k, names)| names.iter().map(|n| (*k, *n)))
            .filter(|(_, n)| !n.is_empty() && same(n))
            .collect();
        let named: BTreeSet<&str> = found.iter().map(|f| f.1).collect();
        // (A section and its group may have one name, or an object and the
        // library it is alone in.)
        let Some(&(kind, name)) = found.first() else {
            continue;
        };
        if named.len() > 1 {
            several = found.into_iter().collect();
            break;
        }
        let of_kind = all.iter().find(|(k, _)| *k == kind).map(|(_, names)| names);
        let indexes = (0u32..)
            .zip(of_kind.into_iter().flatten())
            .filter(|(_, n)| **n == name)
            .map(|(i, _)| i)
            .collect();
        let also = found.iter().map(|f| f.0).filter(|k| *k != kind).collect();
        let part = Part {
            model,
            kind,
            indexes,
            modules: BTreeSet::new(),
        };
        return Ok((part, name.to_string(), also));
    }
    let names: Vec<&str> = kinds.iter().map(|k| k.name()).collect();
    let what = match names.as_slice() {
        [one] => (*one).to_string(),
        [one, other] => format!("{one} or {other}"),
        all => match all.split_last() {
            Some((end, rest)) => format!("{}, or {end}", rest.join(", ")),
            None => "part".into(),
        },
    };
    // (Linked, but all of it folded into others' code, or dropped.)
    let empty = compilands
        .iter()
        .find(|c| kinds.contains(&Kind::Object) && ways[..2].iter().any(|same| same(&c.name)));
    Err(Missing {
        several: !several.is_empty(),
        message: if let (true, Some(c)) = (several.is_empty(), empty) {
            format!(
                "the debug information has the object {}, but none of the image's bytes are from it",
                c.name
            )
        } else if several.is_empty() {
            format!("no {what} '{given}'")
        } else {
            const LISTED: usize = 10;
            let list: Vec<String> = several
                .iter()
                .take(LISTED)
                .map(|(k, n)| format!("\n  {} {n}", k.name()))
                .collect();
            let more = match several.len().saturating_sub(LISTED) {
                0 => String::new(),
                n => format!("\n  and {n} more"),
            };
            format!(
                "'{given}' could be any of {}; give one's name exactly:{}{more}",
                several.len(),
                list.concat()
            )
        },
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bytes_in_both() {
        let r = |a, n| Range::new(a, n, false);
        assert_eq!(common(&[r(0, 10), r(20, 10)], &[r(5, 20)]), 10);
        assert_eq!(common(&[r(0, 10)], &[r(10, 5)]), 0);
        assert_eq!(common(&[r(0, 100)], &[r(10, 5), r(50, 100)]), 55);
        assert_eq!(common(&[r(u64::MAX - 1, 9)], &[r(0, u64::MAX)]), 1);
        assert_eq!(common(&[], &[r(0, 1)]), 0);
    }

    #[test]
    fn overlapping_ranges_count_once() {
        let all = [
            Range::new(8, 8, true),
            Range::new(0, 10, false),
            Range::new(20, 1, false),
        ];
        assert_eq!(
            merged(all.into_iter()),
            [Range::new(0, 16, false), Range::new(20, 1, false)]
        );
    }
}

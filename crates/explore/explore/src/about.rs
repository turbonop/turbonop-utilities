//! What is known of one symbol: which a name means, where it is, and why a
//! name the image doesn't have isn't there.

mod absence;

use std::collections::BTreeMap;
use std::path::Path;
use std::sync::Arc;

use serde::Serialize;
use turbonop_debuginfo::{DebugInfo, LineSpan, MethodKind, SourceLines};
use turbonop_image::ImageView as _;
use turbonop_macho::SliceChoice;
use turbonop_program::Program;
use turbonop_program::classes::Classes;
use turbonop_program::data::address_of;
use turbonop_program_model::lookup::{Lookup, NotFound};
use turbonop_program_model::symbols::{Symbol, SymbolKind};
use turbonop_program_model::templates::strip_parameters;
use turbonop_program_model::{Model, Piece};

pub(crate) use absence::explain;
pub use absence::{Absent, Match, What, Why};

use crate::inlines::{Copies, Inlined};
use crate::symbol_diff::SourceLine;
use crate::{Address, Error, Session};

/// What is asked: everything known of one function or datum.
#[derive(Clone, Copy, Debug)]
pub struct Request<'a> {
    /// The image.
    pub image: &'a Path,
    /// Its debug information (`None`: what is found for it).
    pub debug: Option<&'a Path>,
    /// The symbol's name; or shorter, if just one's answers to it.
    pub name: &'a str,
    /// How many names to give, at most, of those that one the image doesn't
    /// have could be, and of the copies of an inlined function.
    pub limit: usize,
}

/// What is known of a function or datum.
#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Response {
    /// What is to be said of the answer: that there was no debug
    /// information.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub notes: Vec<String>,
    /// Its name.
    pub name: String,
    /// Whether the image has it.
    pub found: bool,
    /// It, if so.
    #[serde(flatten)]
    pub symbol: Option<Present>,
    /// Why not, if not.
    #[serde(flatten)]
    pub absent: Option<Absent>,
    /// The class that declares it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub member_of: Option<String>,
    /// How that does, in words (empty: it doesn't by this name).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub declared: Option<Vec<&'static str>>,
}

/// A function or datum the image has.
#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Present {
    /// Its kind (`function`).
    pub kind: &'static str,
    /// Its address, as the image has it.
    pub address: Address,
    /// Its address, relative to the image's start.
    pub rva: Address,
    /// Its bytes in the file (a function's, with its separated blocks').
    pub file: u64,
    /// Its bytes in memory.
    pub vm: u64,
    /// Where it is, and what it is from.
    pub placement: Placement,
    /// The source line it is defined at.
    #[serde(flatten)]
    pub source: Option<SourceLine>,
    /// The one it is folded into (whose bytes it shares).
    pub folded_into: Option<String>,
    /// Those folded into it.
    pub folded_names: Vec<String>,
    /// Its code's blocks, of a function PGO split.
    pub blocks: Vec<Block>,
    /// The functions inlined into it.
    pub inlined_functions: Vec<InlinedFunction>,
    /// That all there is of them is their names: how many copies, their
    /// bytes, and how deep they are isn't recorded.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub inlined_unplaced: bool,
    /// If it is one of so many instances of a generic function, and which
    /// of them those were inlined into isn't recorded.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub inlined_instance_count: Option<u32>,
    /// Its copies inlined into other functions, besides its own code.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub inlined_copies: Option<Copies>,
    /// What PGO's training counted of it (a PDB's).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pgo: Option<Pgo>,
}

/// A block of a function's code.
#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Block {
    /// Which: `primary` or `separated`.
    pub block: &'static str,
    /// Its address, as the image has it.
    pub address: Address,
    /// Its address, relative to the image's start.
    pub rva: Address,
    /// Its bytes in the file.
    pub file: u64,
    /// Its bytes in memory.
    pub vm: u64,
    /// Where it is, and what it is from.
    pub placement: Placement,
}

/// A function inlined into another.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct InlinedFunction {
    /// Its name.
    pub name: String,
    /// How many copies of it there are.
    pub copy_count: usize,
    /// Their bytes (their own, not those of what is inlined into them).
    pub size: u64,
    /// How deep the shallowest is (0: in the function itself).
    pub depth: u32,
}

/// What PGO did with a function, and what its training counted. (The
/// counts are there only if the function was optimized with them.)
#[derive(Clone, Copy, Debug, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
#[allow(missing_docs)]
pub struct Pgo {
    pub optimized: bool,
    pub counts_valid: bool,
    pub optimized_for_speed: bool,
    pub invocations: Option<u32>,
    pub dynamic_instructions: Option<u64>,
    pub instructions: Option<u32>,
    pub live_instructions: Option<u32>,
}

/// Finds what is known of `request`'s function or datum.
///
/// # Errors
///
/// If the image or its debug information can't be read, or `session` was
/// cancelled. (A name the image doesn't have is no error: the answer says
/// why it isn't there.)
pub fn compute(session: &Session, request: &Request<'_>) -> Result<Response, Error> {
    let opened = session.open_or_infer(request.image, request.debug)?;
    let program = opened.program()?;
    let symbols = program.symbols()?;
    let model = program.model()?;
    session.check()?;
    let mut files = vec![opened.path(), opened.debug_path()];
    files.extend(opened.split_paths());
    // (By an address in it, or its mangled name, too.)
    let found = match address_of(request.name) {
        Some(at) => {
            let place = program.place(at)?;
            let around = place.map(|at| program.symbol_around(at)).transpose()?;
            let nothing = || Error::NotFound(format!("nothing that has a name is at {at:#x}"));
            Some(vec![around.flatten().ok_or_else(nothing)?])
        }
        None => find(symbols, request.name)
            .ok()
            .or_else(|| find(symbols, &demangled(request.name)?).ok())
            .or_else(|| listed(&program, symbols, request.name)),
    };
    let found = found.unwrap_or_default();
    let mut response = match found.first() {
        Some(&main) => {
            let source = source_line(&program.debug, &files, main, session.slice());
            let inlined = match is_code(main.kind) {
                true => Inlined::read(&program).unwrap_or_default(),
                false => Arc::default(),
            };
            let mut r = present(&found, main, &program, symbols, model, &inlined);
            if let Some(s) = &mut r.symbol {
                s.source = source.map(|(file, line)| SourceLine { source: file, line });
                if let [name] = inlined
                    .answering(crate::managed::of_il(&main.name))
                    .as_slice()
                {
                    let copies = inlined.copies_of(&program, symbols, name, request.limit);
                    s.inlined_copies = Some(copies);
                }
            }
            r
        }
        None if let Some((name, absent, class)) =
            absence::bodiless(request.image, &program, request.name) =>
        {
            Response {
                notes: Vec::new(),
                name,
                found: false,
                symbol: None,
                absent: Some(absent),
                member_of: Some(class),
                declared: None,
            }
        }
        None => {
            let name = demangled(request.name);
            let name = name.as_deref().unwrap_or(request.name);
            let (absent, method) = explain(session, &program, name, request.limit)?;
            let (member_of, declared) = declaration(method);
            Response {
                notes: Vec::new(),
                name: name.to_string(),
                found: false,
                symbol: None,
                absent: Some(absent),
                member_of,
                declared,
            }
        }
    };
    response.notes = crate::session::notes_of_sizes(&opened);
    Ok(response)
}

/// What `name` is mangled from, if it is a mangled name.
fn demangled(name: &str) -> Option<String> {
    let mut demangler = turbonop_demangle::Demangler::new();
    // (Mach-O's, with one underscore more.)
    let demangle = |n: &str, d: &mut turbonop_demangle::Demangler| {
        d.demangle(n, turbonop_demangle::msvc::flags::NO_PTR64)
    };
    demangle(name, &mut demangler)
        .or_else(|| demangle(name.strip_prefix('_')?, &mut demangler))
        .filter(|n| !n.is_empty() && n != name)
}

/// The symbols of the function or datum the image's own table of symbols
/// (or a PDB's public ones) calls `name`, or what that demangles to (as
/// wasm-ld's `name` section has them): debug information spells some names
/// otherwise than demanglers do.
fn listed<'s>(program: &Program<'_>, symbols: &'s [Symbol], name: &str) -> Option<Vec<&'s Symbol>> {
    let demangled = demangled(name);
    let called =
        |n: &[u8]| n == name.as_bytes() || demangled.as_ref().is_some_and(|d| n == d.as_bytes());
    let public = program.debug.publics_matching(called);
    let address = public.first().map(|p| p.0).or_else(|| {
        let own = program.image.symbols();
        own.iter().find(|s| called(s.name)).map(|s| s.address)
    })?;
    let shown = symbols
        .iter()
        .filter(|s| s.addr == address)
        .min_by_key(|s| (s.folded, s.kind == SymbolKind::Public))?;
    find(symbols, &shown.name).ok()
}

/// What is known of a symbol the image has (but its source line, and the
/// copies of it inlined into others).
fn present(
    found: &[&Symbol],
    main: &Symbol,
    program: &Program<'_>,
    symbols: &[Symbol],
    model: &Model,
    inlined: &Inlined,
) -> Response {
    let debug = &program.debug;
    let shown = |address: u64| Address(program.image.shown_address(address));
    let code = is_code(main.kind);
    // Identical code folding: the symbol whose bytes these are, and the
    // other names at its address (of its kind: code with code, data with
    // data).
    let at: Vec<&Symbol> = symbols
        .iter()
        .filter(|s| s.addr == main.addr && is_code(s.kind) == code && s.name != main.name)
        .filter(|s| !matches!(s.kind, SymbolKind::SeparatedBlock))
        .collect();
    let (folded_into, folded) = if main.folded {
        let into = at.iter().find(|s| !s.folded).map(|s| s.name.clone());
        (into, Vec::new())
    } else {
        let folded = at.iter().filter(|s| s.folded).map(|s| s.name.clone());
        (None, folded.collect())
    };
    // Its bytes (a folded name has none of its own: its canonical's).
    let size = found
        .iter()
        .filter(|s| !s.folded)
        .fold(turbonop_program_model::Size::default(), |a, s| a + s.size);
    let blocks = found
        .iter()
        .filter_map(|s| {
            let block = match s.kind {
                SymbolKind::PrimaryBlock => "primary",
                SymbolKind::SeparatedBlock => "separated",
                _ => return None,
            };
            Some(Block {
                block,
                address: shown(s.addr),
                rva: Address(s.addr),
                file: s.size.file,
                vm: s.size.vm,
                placement: placement(model, s.addr),
            })
        })
        .collect();
    let method = code
        .then(|| method_of(debug, &*program.classes().ok()?, &main.name))
        .flatten();
    let frame = code
        .then(|| debug.variables(main.compiland, main.addr).ok().flatten())
        .flatten();
    let pgo = frame
        .filter(|_| matches!(debug, DebugInfo::Pdb(_)))
        .map(|f| Pgo {
            optimized: f.pgo_optimized(),
            counts_valid: f.pgo_counts_valid(),
            optimized_for_speed: f.optimized_for_speed(),
            invocations: f.pgo.map(|p| p.invocations),
            dynamic_instructions: f.pgo.map(|p| p.dynamic_instructions),
            instructions: f.pgo.map(|p| p.instructions),
            live_instructions: f.pgo.map(|p| p.live_instructions),
        });
    let (member_of, declared) = declaration(method);
    Response {
        notes: Vec::new(),
        name: main.name.clone(),
        found: true,
        symbol: Some(Present {
            kind: main.kind.label(),
            address: shown(main.addr),
            rva: Address(main.addr),
            file: size.file,
            vm: size.vm,
            placement: placement(model, main.addr),
            source: None,
            folded_into,
            folded_names: folded,
            blocks,
            inlined_functions: inlined_into(inlined, main.addr),
            inlined_unplaced: inlined.found().unplaced.is_some(),
            inlined_instance_count: inlined.instances(main.addr).map(|(_, count)| count),
            inlined_copies: None,
            pgo,
        }),
        absent: None,
        member_of,
        declared,
    }
}

/// The class that declares a function, and how, in words.
fn declaration(
    method: Option<(String, Vec<Declared>)>,
) -> (Option<String>, Option<Vec<&'static str>>) {
    method
        .map(|(class, all)| (class, all.into_iter().map(Declared::words).collect()))
        .unzip()
}

/// The functions inlined into the function at `addr` (its inline sites,
/// at any depth), by inlinee: copies, bytes of their own (not those of
/// functions inlined into them), and the depth of the shallowest.
fn inlined_into(all: &Inlined, addr: u64) -> Vec<InlinedFunction> {
    let mut by: BTreeMap<u32, InlinedFunction> = BTreeMap::new();
    for (s, own) in all.within(addr) {
        let e = by.entry(s.inlinee).or_insert_with(|| InlinedFunction {
            name: all
                .found()
                .inlinees
                .get(s.inlinee as usize)
                .cloned()
                .unwrap_or_default(),
            copy_count: 0,
            size: 0,
            depth: u32::MAX,
        });
        e.copy_count += 1;
        e.size = e.size.saturating_add(own);
        e.depth = e.depth.min(s.depth);
    }
    let mut out: Vec<InlinedFunction> = by.into_values().collect();
    out.sort_by(|a, b| b.size.cmp(&a.size).then_with(|| a.name.cmp(&b.name)));
    out
}

/// How a class declares a member function.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Declared {
    /// What kind of function it says it is.
    pub kind: MethodKind,
    /// If it is virtual, whether it overrides a base's, if that is known.
    pub overrides: Option<bool>,
}

impl Declared {
    /// It in words.
    fn words(self) -> &'static str {
        match (self.kind, self.overrides) {
            (MethodKind::Plain, _) => "not virtual",
            (MethodKind::Static, _) => "static",
            (MethodKind::Friend, _) => "a friend",
            (kind, overrides) => match (kind.is_virtual(), kind.is_pure(), overrides) {
                (false, ..) => "declared",
                (_, false, Some(true)) => "virtual, overriding a base's",
                (_, false, Some(false)) => "virtual, introduced here",
                (_, false, None) => "virtual",
                (_, true, Some(true)) => "pure virtual, overriding a base's",
                (_, true, Some(false)) => "pure virtual, introduced here",
                (_, true, None) => "pure virtual",
            },
        }
    }
}

/// Whether symbols of `kind` are code.
pub fn is_code(kind: SymbolKind) -> bool {
    matches!(
        kind,
        SymbolKind::Function
            | SymbolKind::PrimaryBlock
            | SymbolKind::SeparatedBlock
            | SymbolKind::Thunk
            | SymbolKind::NativeCode
            | SymbolKind::IlCode
            | SymbolKind::Inferred
    )
}

/// The symbols named `name` (or, if none is, those of the one name that
/// answers to it: see `turbonop_program_model::lookup`): its main symbol first.
///
/// # Errors
///
/// If no name answers, or several do.
pub fn find<'s>(symbols: &'s [Symbol], name: &str) -> Result<Vec<&'s Symbol>, NotFound> {
    let mut found: Vec<&Symbol> = symbols.iter().filter(|s| s.name == name).collect();
    if found.is_empty() {
        // (By name, not address: a name can have several symbols, a
        // function's blocks or a static's copies.)
        let mut one = Lookup::new(name);
        one.offer_names(symbols, |s| &s.name, |i| symbols[i].name.as_str());
        let one = one.take()?;
        found = symbols.iter().filter(|s| s.name == one).collect();
    }
    // The main symbol (not a separated block, not folded) first.
    found.sort_by_key(|s| (s.kind == SymbolKind::SeparatedBlock, s.folded, s.addr));
    Ok(found)
}

/// Where something is, and what it is from.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Placement {
    /// Its section.
    pub section: Option<String>,
    /// Its COFF group.
    pub group: Option<String>,
    /// What that group holds, if it is a known one.
    pub group_description: Option<String>,
    /// The compiland (the object file) it is from.
    pub compiland: Option<String>,
    /// The library that is from, if it isn't the object by itself.
    pub library: Option<String>,
    /// How sure the library is, or (if there is none) that it is from none:
    /// `certain`, `likely`, or `not-known`; nothing, if the object isn't
    /// known.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub library_known: Option<&'static str>,
}

/// What is at `addr`, of what the compilands contribute.
pub(crate) fn piece_at(model: &Model, addr: u64) -> Option<&Piece> {
    let i = model.pieces.partition_point(|p| p.range.addr <= addr);
    i.checked_sub(1)
        .map(|j| &model.pieces[j])
        .filter(|p| addr < p.range.addr.saturating_add(p.range.len.max(1)))
}

/// Where `addr` is: its section, COFF group, compiland, and library.
pub fn placement(model: &Model, addr: u64) -> Placement {
    let piece = piece_at(model, addr);
    let section = model
        .sections
        .iter()
        .rfind(|s| s.addr <= addr && addr < s.addr.saturating_add(s.size.vm.max(s.size.file)));
    let group = piece
        .and_then(|p| model.groups.get(p.group as usize))
        .or_else(|| {
            model.groups.iter().rfind(|g| {
                g.addr <= addr && addr < g.addr.saturating_add(g.size.vm.max(g.size.file))
            })
        });
    let compiland = piece.and_then(|p| model.compilands.get(p.compiland as usize));
    // (An object linked by itself is its own library: not said twice.)
    let library = compiland
        .and_then(|c| model.libraries.get(c.library as usize))
        .filter(|l| compiland.is_none_or(|c| c.name != l.name));
    Placement {
        section: section.map(|s| s.name.clone()),
        group: group.map(|g| g.name.clone()),
        group_description: group
            .and_then(|g| turbonop_size::describe::group(&g.name))
            .map(ToString::to_string),
        compiland: compiland.map(|c| c.name.clone()).filter(|n| !n.is_empty()),
        library: library.map(|l| l.name.clone()).filter(|n| !n.is_empty()),
        library_known: compiland.map(|c| c.library_known.certainty()),
    }
}

/// The source line that the code or data `of` starts at, by the line tables
/// (of `files`: the image, and its debug information's).
pub fn source_line(
    debug: &DebugInfo<'_>,
    files: &[&Path],
    of: &Symbol,
    slice: SliceChoice,
) -> Option<(String, u32)> {
    let lines = turbonop_program::source_lines(debug, files, slice).ok()?;
    let span = first_span(&lines, of.addr, of.size.vm, of.kind)?;
    Some((lines.files.get(span.file as usize)?.clone(), span.line))
}

/// The first of the line tables' spans for the `size` bytes at `start`, a
/// symbol's of the kind `kind`: the one the first byte is in. (IL has a
/// header before its first instruction, which no line is of.)
pub(crate) fn first_span(
    lines: &SourceLines,
    start: u64,
    size: u64,
    kind: SymbolKind,
) -> Option<&LineSpan> {
    let i = lines.spans.partition_point(|s| s.addr <= start);
    let at_start = i
        .checked_sub(1)
        .map(|j| &lines.spans[j])
        .filter(|s| start < s.addr.saturating_add(s.size.max(1)));
    let after_header = || {
        let end = start.saturating_add(size);
        let next = lines.spans.get(i).filter(|s| s.addr < end);
        next.filter(|_| kind == SymbolKind::IlCode)
    };
    at_start.or_else(after_header)
}

/// What the class of `name` (a member function) says of it: the class,
/// and how it is declared, if one class declares it.
pub fn method_of(
    debug: &DebugInfo<'_>,
    classes: &Classes,
    name: &str,
) -> Option<(String, Vec<Declared>)> {
    let scopes = turbonop_program_model::members::scopes(name);
    let class = scopes.iter().find_map(|s| classes.named(s))?;
    let unqualified = strip_parameters(name).trim();
    let short = scopes
        .first()
        .and_then(|s| unqualified.strip_prefix(*s))
        .and_then(|r| r.strip_prefix("::"))
        .unwrap_or(unqualified);
    // (DWARF says only that it is virtual: what its bases have tells.)
    let recorded = debug.recorded().overriding;
    let mut namer = turbonop_program_model::names::Namer::new(debug);
    let mut kinds: Vec<Declared> = class
        .methods
        .iter()
        .filter(|m| m.name == short)
        .map(|m| Declared {
            kind: m.kind,
            overrides: match m.kind {
                MethodKind::IntroVirtual | MethodKind::PureIntroVirtual => Some(false),
                MethodKind::Virtual | MethodKind::PureVirtual if recorded => Some(true),
                MethodKind::Virtual | MethodKind::PureVirtual => {
                    namer.overrides(classes.all(), class, m)
                }
                _ => None,
            },
        })
        .collect();
    kinds.dedup();
    Some((class.name.clone(), kinds))
}

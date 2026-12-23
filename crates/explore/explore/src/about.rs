//! What is known of one symbol: which a name means, where it is, and why a
//! name the image doesn't have isn't there.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::path::Path;

use serde::Serialize;
use turbonop_debuginfo::{DebugInfo, MethodKind};
use turbonop_image::ImageView as _;
use turbonop_macho::SliceChoice;
use turbonop_program::Program;
use turbonop_program_model::Model;
use turbonop_program_model::lookup::{Lookup, NotFound};
use turbonop_program_model::symbols::{Symbol, SymbolKind};
use turbonop_program_model::templates::strip_parameters;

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
}

/// What is known of a function or datum.
#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Response {
    /// What is to be said of the answer: that there was no debug
    /// information.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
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
    pub source: Option<SourceLine>,
    /// The one it is folded into (whose bytes it shares).
    pub folded_into: Option<String>,
    /// Those folded into it.
    pub folded: Vec<String>,
    /// Its code's blocks, of a function PGO split.
    pub blocks: Vec<Block>,
    /// The functions inlined into it.
    pub inlined: Vec<InlinedFunction>,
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
    pub copies: usize,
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

/// A function or datum the image doesn't have.
#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Absent {
    /// Why, as text.
    pub reason: String,
    /// How many names are like it (looked for only if nothing else explains
    /// it).
    pub similar_count: usize,
    /// The first few of them: a hint.
    pub similar: Vec<String>,
    /// Its copies inlined into other functions.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub inlined_copies: Option<InlinedInto>,
}

/// The copies of a function inlined into others, and which those are.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct InlinedInto {
    /// How many copies.
    pub copies: usize,
    /// In how many functions.
    pub functions: usize,
    /// Their bytes.
    pub size: u64,
    /// Those functions' names.
    pub into: Vec<String>,
}

/// How many names like one not found are given.
const SIMILAR_SHOWN: usize = 8;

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
    let found = find(symbols, request.name).unwrap_or_default();
    let mut response = match found.first() {
        Some(&main) => {
            let source = source_line(&program.debug, &files, main.addr, session.slice());
            let mut r = present(&found, main, &program, symbols, model);
            if let Some(s) = &mut r.symbol {
                s.source = source.map(|(file, line)| SourceLine { file, line });
            }
            r
        }
        None => absent(request.name, symbols, &program.debug),
    };
    response.note = crate::session::note(&opened);
    Ok(response)
}

/// What is known of a symbol the image has (but its source line).
fn present(
    found: &[&Symbol],
    main: &Symbol,
    program: &Program<'_>,
    symbols: &[Symbol],
    model: &Model,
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
    let method = code.then(|| method_of(debug, &main.name)).flatten();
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
        note: None,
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
            folded,
            blocks,
            inlined: if code {
                inlined_into(debug, main.addr)
            } else {
                Vec::new()
            },
            pgo,
        }),
        absent: None,
        member_of,
        declared,
    }
}

/// The class that declares a function, and how, in words.
fn declaration(
    method: Option<(String, Vec<MethodKind>)>,
) -> (Option<String>, Option<Vec<&'static str>>) {
    method
        .map(|(class, kinds)| (class, kinds.into_iter().map(kind_words).collect()))
        .unzip()
}

/// Why a name the image doesn't have isn't there.
fn absent(name: &str, symbols: &[Symbol], debug: &DebugInfo<'_>) -> Response {
    let Absence {
        reason,
        inlined,
        method,
    } = absence(debug, name);
    // (Names like it only where nothing explains it.)
    let similar = if inlined.is_some() || method.is_some() {
        Vec::new()
    } else {
        similar(symbols, name)
    };
    let inlined_copies = inlined.map(|inlined| {
        // The functions its copies are in, by name.
        let mut into: Vec<&str> = inlined
            .functions
            .iter()
            .filter_map(|&a| {
                symbols
                    .iter()
                    .find(|s| s.addr == a && !s.folded && is_code(s.kind))
                    .map(|s| s.name.as_str())
            })
            .collect();
        into.sort_unstable();
        into.dedup();
        InlinedInto {
            copies: inlined.copies,
            functions: inlined.functions.len(),
            size: inlined.size,
            into: into.into_iter().map(ToString::to_string).collect(),
        }
    });
    let (member_of, declared) = declaration(method);
    Response {
        note: None,
        name: name.to_string(),
        found: false,
        symbol: None,
        absent: Some(Absent {
            reason,
            similar_count: similar.len(),
            similar: similar
                .into_iter()
                .take(SIMILAR_SHOWN)
                .map(ToString::to_string)
                .collect(),
            inlined_copies,
        }),
        member_of,
        declared,
    }
}

/// `name` without its parameters.
fn bare(name: &str) -> &str {
    strip_parameters(name).trim()
}

/// The functions inlined into the function at `addr` (its inline sites,
/// at any depth), by inlinee: copies, bytes of their own (not those of
/// functions inlined into them), and the depth of the shallowest.
fn inlined_into(debug: &DebugInfo<'_>, addr: u64) -> Vec<InlinedFunction> {
    let Ok(all) = debug.inline_sites() else {
        return Vec::new();
    };
    let sites: Vec<turbonop_debuginfo::InlineSite> = all
        .sites
        .iter()
        .filter(|s| s.function == addr)
        .cloned()
        .collect();
    let own = turbonop_debuginfo::exclusive_sizes_by_index(&sites);
    let mut by: BTreeMap<u32, InlinedFunction> = BTreeMap::new();
    for (s, own) in sites.iter().zip(own) {
        let e = by.entry(s.inlinee).or_insert_with(|| InlinedFunction {
            name: all
                .inlinees
                .get(s.inlinee as usize)
                .cloned()
                .unwrap_or_default(),
            copies: 0,
            size: 0,
            depth: u32::MAX,
        });
        e.copies += 1;
        e.size = e.size.saturating_add(own.unwrap_or(0));
        e.depth = e.depth.min(s.depth);
    }
    let mut out: Vec<InlinedFunction> = by.into_values().collect();
    out.sort_by(|a, b| b.size.cmp(&a.size).then_with(|| a.name.cmp(&b.name)));
    out
}

fn kind_words(kind: MethodKind) -> &'static str {
    match kind {
        MethodKind::Plain => "not virtual",
        MethodKind::Virtual => "virtual, overriding a base's",
        MethodKind::IntroVirtual => "virtual, introduced here",
        MethodKind::PureVirtual => "pure virtual, overriding a base's",
        MethodKind::PureIntroVirtual => "pure virtual, introduced here",
        MethodKind::Static => "static",
        MethodKind::Friend => "a friend",
        _ => "declared",
    }
}

/// The names that have `name` in them (any case), for a name not found.
fn similar<'s>(symbols: &'s [Symbol], name: &str) -> Vec<&'s str> {
    let matching = |needle: &str| -> Vec<&'s str> {
        let needle = needle.to_lowercase();
        symbols
            .iter()
            .filter(|s| !s.folded && (is_code(s.kind) || s.kind == SymbolKind::Data))
            .filter(|s| s.name.to_lowercase().contains(&needle))
            .map(|s| s.name.as_str())
            .collect()
    };
    // The whole name, else its last part (`_Emplace_reallocate` of a
    // template's member, its arguments spelled otherwise).
    let mut out = matching(bare(name));
    if out.is_empty() {
        let unqualified = bare(name);
        let last = turbonop_program_model::members::scopes(name)
            .first()
            .and_then(|s| unqualified.strip_prefix(*s))
            .map_or(unqualified, |r| r.trim_start_matches(':'));
        let last = last.split('<').next().unwrap_or(last);
        if last.len() >= 3 {
            out = matching(last);
        }
    }
    out.sort_unstable();
    out.dedup();
    out
}

/// Whether symbols of `kind` are code.
pub fn is_code(kind: SymbolKind) -> bool {
    matches!(
        kind,
        SymbolKind::Function
            | SymbolKind::PrimaryBlock
            | SymbolKind::SeparatedBlock
            | SymbolKind::Thunk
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
        let mut ids: HashMap<&str, u64> = HashMap::new();
        let mut one = Lookup::new(name);
        for s in symbols {
            let next = ids.len() as u64;
            let id = *ids.entry(&s.name).or_insert(next);
            one.offer(id, &s.name, || s.name.as_str());
        }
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
}

/// Where `addr` is: its section, COFF group, compiland, and library.
pub fn placement(model: &Model, addr: u64) -> Placement {
    let i = model.pieces.partition_point(|p| p.range.addr <= addr);
    let piece = i
        .checked_sub(1)
        .map(|j| &model.pieces[j])
        .filter(|p| addr < p.range.addr.saturating_add(p.range.len.max(1)));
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
    }
}

/// The source line the code at `addr` starts at, by the line tables (of
/// `files`: the image, and its debug information's).
pub fn source_line(
    debug: &DebugInfo<'_>,
    files: &[&Path],
    addr: u64,
    slice: SliceChoice,
) -> Option<(String, u32)> {
    let lines =
        turbonop_program::cache::remember(files, slice, "source lines", || debug.source_lines())
            .ok()?;
    let i = lines.spans.partition_point(|s| s.addr <= addr);
    let span = i
        .checked_sub(1)
        .map(|j| &lines.spans[j])
        .filter(|s| addr < s.addr.saturating_add(s.size.max(1)))?;
    Some((lines.files.get(span.file as usize)?.clone(), span.line))
}

/// The copies of a function inlined into others.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InlinedCopies {
    /// How many.
    pub copies: usize,
    /// The functions they are in, by address.
    pub functions: Vec<u64>,
    /// Their bytes (their own, not those of what is inlined into them).
    pub size: u64,
}

/// The copies of `name` inlined into other functions, if there are any.
fn inlined_copies(debug: &DebugInfo<'_>, name: &str) -> Option<InlinedCopies> {
    let all = debug.inline_sites().ok()?;
    // (With its parameters or not, on either side: not all debug
    // information has an inlined function's.)
    let bare = strip_parameters(name).trim();
    let wanted: Vec<u32> = all
        .inlinees
        .iter()
        .enumerate()
        .filter(|(_, n)| *n == name || *n == bare || strip_parameters(n).trim() == name)
        .filter_map(|(i, _)| u32::try_from(i).ok())
        .collect();
    if wanted.is_empty() {
        return None;
    }
    let own = turbonop_debuginfo::exclusive_sizes_by_index(&all.sites);
    let mut copies = 0;
    let mut size = 0u64;
    let mut functions = BTreeSet::new();
    for (s, own) in all.sites.iter().zip(own) {
        if wanted.contains(&s.inlinee) {
            copies += 1;
            size = size.saturating_add(own.unwrap_or(0));
            functions.insert(s.function);
        }
    }
    (copies > 0).then(|| InlinedCopies {
        copies,
        functions: functions.into_iter().collect(),
        size,
    })
}

/// What the class of `name` (a member function) says of it: the class,
/// and how it is declared, if one class declares it.
pub fn method_of(debug: &DebugInfo<'_>, name: &str) -> Option<(String, Vec<MethodKind>)> {
    let classes = debug.classes().ok()?;
    let by_name: HashMap<String, &turbonop_debuginfo::Class> = classes
        .iter()
        .map(|c| {
            (
                turbonop_program_model::members::normalize(c.recorded_name()),
                c,
            )
        })
        .collect();
    let scopes = turbonop_program_model::members::scopes(name);
    let class = scopes
        .iter()
        .find_map(|s| by_name.get(&turbonop_program_model::members::normalize(s)))?;
    let unqualified = strip_parameters(name).trim();
    let short = scopes
        .first()
        .and_then(|s| unqualified.strip_prefix(*s))
        .and_then(|r| r.strip_prefix("::"))
        .unwrap_or(unqualified);
    let mut kinds: Vec<MethodKind> = class
        .methods
        .iter()
        .filter(|m| m.name == short)
        .map(|m| m.kind)
        .collect();
    kinds.dedup();
    Some((class.name.clone(), kinds))
}

/// Why a name the image doesn't have isn't there.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Absence {
    /// That, as text.
    pub reason: String,
    /// Its copies inlined into other functions.
    pub inlined: Option<InlinedCopies>,
    /// The class that declares it, and how.
    pub method: Option<(String, Vec<MethodKind>)>,
}

/// Why `name`, which no symbol has, isn't in the image.
pub fn absence(debug: &DebugInfo<'_>, name: &str) -> Absence {
    let inlined = inlined_copies(debug, name);
    let method = method_of(debug, name).filter(|(_, kinds)| !kinds.is_empty());
    let plural =
        |n: usize, one: &str, many: &str| format!("{n} {}", if n == 1 { one } else { many });
    let reason = if let Some(InlinedCopies {
        copies,
        functions,
        size,
    }) = &inlined
    {
        format!(
            "inlined wherever it is called: {}, in {}, {size} bytes in all; no copy of its own",
            plural(*copies, "inlined copy", "inlined copies"),
            plural(functions.len(), "function", "functions")
        )
    } else if method.is_some() {
        "declared, with no code in the image: nothing called it, so the linker removed it (/OPT:REF, --gc-sections, -dead_strip), or no code of it was ever compiled in".to_string()
    } else if debug.is_none() {
        "no symbol or export has that name, and without debug information nothing says whether it was compiled in under it".to_string()
    } else {
        "neither it nor a declaration of it is in the debug information: never compiled in, or removed by the linker as nothing referred to it (/OPT:REF and /Gw, --gc-sections, -dead_strip)".to_string()
    };
    Absence {
        reason,
        inlined,
        method,
    }
}

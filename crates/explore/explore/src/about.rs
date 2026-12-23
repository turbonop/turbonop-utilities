//! What is known of one symbol: which a name means, where it is, and why a
//! name the image doesn't have isn't there.

use std::collections::{BTreeSet, HashMap};
use std::path::Path;

use serde::Serialize;
use turbonop_debuginfo::{DebugInfo, MethodKind};
use turbonop_macho::SliceChoice;
use turbonop_size::Model;
use turbonop_size::findings::strip_parameters;
use turbonop_size::lookup::{Lookup, NotFound};
use turbonop_size::symbols::{Symbol, SymbolKind};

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
/// answers to it: see `turbonop_size::lookup`): its main symbol first.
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
        .map(|c| (turbonop_size::members::normalize(c.recorded_name()), c))
        .collect();
    let scopes = turbonop_size::members::scopes(name);
    let class = scopes
        .iter()
        .find_map(|s| by_name.get(&turbonop_size::members::normalize(s)))?;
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

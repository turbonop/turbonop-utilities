//! Why a name isn't an image's: what the image and its debug information
//! have of it instead, and what they can't say.

use std::collections::HashMap;
use std::path::Path;

use serde::Serialize;
use turbonop_debuginfo::InlineSites;
use turbonop_image::{ExportTarget, ImageView as _, Imported};
use turbonop_program::Program;
use turbonop_program_model::bytecode::method_named;
use turbonop_program_model::lookup::Lookup;
use turbonop_program_model::members;
use turbonop_program_model::symbols::{Symbol, SymbolKind};
use turbonop_program_model::templates::strip_parameters;

use super::{Declared, is_code, method_of};
use crate::bodiless::{NativeDefinition, explained};
use crate::inlines::{Copies, Inlined};
use crate::{Address, Error, Session, types};

/// Why an image has no one function or datum of a name: the most that is
/// known of it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum Why {
    /// The name could be any of several.
    Ambiguous,
    /// It has no code of its own, but is inlined into other functions.
    Inlined,
    /// The linker dropped its code, and code that was kept calls it: it was
    /// folded with another function.
    Folded,
    /// The linker dropped its code.
    Discarded,
    /// Another library has it: this image imports it, or forwards it.
    Elsewhere,
    /// A class declares it, and no code of it is in the image.
    Declared,
    /// It is a method of Java's or Android's that has no bytecode: abstract,
    /// or native.
    NoBytecode,
    /// It is a type.
    Type,
    /// Nothing the debug information records has the name.
    Unrecorded,
    /// There is no debug information to say.
    Unknown,
}

/// A function or datum the image doesn't have.
#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Absent {
    /// Why.
    pub why: Why,
    /// That, as text.
    pub reason: String,
    /// What the image and its debug information can't say of it, if that
    /// matters: as text.
    pub not_recorded: Vec<&'static str>,
    /// Its copies inlined into other functions.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub inlined_copies: Option<Copies>,
    /// The native libraries that define it, if it is a native method of
    /// Java's or Android's.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub native_definitions: Vec<NativeDefinition>,
    /// The type of the name.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub type_name: Option<String>,
    /// How many names it could be, or (if nothing explains it) are like it.
    pub match_count: usize,
    /// Those, to the limit.
    pub matches: Vec<Match>,
}

/// Something with a name like one asked for.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Match {
    /// What it is.
    pub what: What,
    /// Its name.
    pub name: String,
    /// Its address, as the image has it, if it has one.
    pub address: Option<Address>,
}

/// What something with a name is.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum What {
    /// A function the image has.
    Function,
    /// A datum it has.
    Data,
    /// A function it has only inlined copies of.
    Inlined,
    /// A function the linker dropped the code of.
    Discarded,

    /// A type.
    Type,
}

/// The function or datum `name` isn't, of the class that declares it: the
/// class, and how it is declared.
pub(super) type Declaration = Option<(String, Vec<Declared>)>;

/// What `program` has of a name that none of its symbols answers to alone,
/// and why; and the class that declares it. At most `limit` of each list.
pub(crate) fn explain(
    session: &Session,
    program: &Program<'_>,
    name: &str,
    limit: usize,
) -> Result<(Absent, Declaration), Error> {
    let symbols = program.symbols()?;
    let debug = &program.debug;
    let several = answering(program, symbols, name);
    if several.len() > 1 {
        let reason = "the name could be any of several: give more of it".to_string();
        let mut absent = Absent::new(Why::Ambiguous, reason);
        absent.list(several, limit);
        return Ok((absent, None));
    }
    session.check()?;
    let kept = Inlined::read(program).unwrap_or_default();
    let sites = kept.found();
    let inlined = kept.answering(name);
    if inlined.len() > 1 {
        let reason = format!(
            "no code of its own is in the image, and the name could be any of {} functions \
             inlined into others: give more of it",
            inlined.len()
        );
        let mut absent = Absent::new(Why::Ambiguous, reason);
        let matches = inlined.iter().map(|n| Match::of(What::Inlined, n));
        absent.list(matches.collect(), limit);
        return Ok((absent, None));
    }
    let dropped = Dropped::read(program);
    let discarded = dropped.answering(name);
    let declared = declaration(program, name);
    session.check()?;
    // (The types are read only if nothing else has the name.)
    if let [inlined] = inlined.as_slice() {
        let copies = kept.copies_of(program, symbols, inlined, limit);
        let functions = plural(copies.function_count as u64, "function", "functions");
        let which = match copies.unplaced {
            true => functions,
            false => format!(
                "{}, in {functions}, {} in all",
                plural(copies.copy_count as u64, "copy", "copies"),
                plural(copies.size, "byte", "bytes"),
            ),
        };
        let reason = format!(
            "only copies of it inlined into others are: {which}; {}",
            match discarded.len() {
                1 => "the linker dropped the code of its own",
                _ => "no code of its own is in the image",
            }
        );
        let mut absent = Absent::new(Why::Inlined, reason);
        absent.inlined_copies = Some(copies);
        return Ok((absent, declared));
    }
    if let [(_, called)] = discarded.as_slice() {
        let absent = if *called {
            Absent::new(
                Why::Folded,
                "the linker dropped its code, though code it kept calls it: it was folded with \
                 another function of the same code (ICF), and its calls go to that one"
                    .to_string(),
            )
        } else {
            let mut absent = Absent::new(
                Why::Discarded,
                "it was compiled, and the linker dropped its code".to_string(),
            );
            absent.not_recorded.push(
                "whether nothing referred to it (--gc-sections), or it was folded with a \
                 function of the same code (ICF)",
            );
            absent
        };
        return Ok((absent, declared));
    }
    if discarded.len() > 1 {
        let reason = format!(
            "not in the image, and the name could be any of {} functions the linker dropped the \
             code of: give more of it",
            discarded.len()
        );
        let mut absent = Absent::new(Why::Ambiguous, reason);
        let matches = discarded.iter().map(|(n, _)| Match::of(What::Discarded, n));
        absent.list(matches.collect(), limit);
        return Ok((absent, None));
    }
    if let Some(reason) = elsewhere(program, name) {
        return Ok((Absent::new(Why::Elsewhere, reason), declared));
    }
    if debug.is_none() {
        let mut absent = Absent::new(
            Why::Unknown,
            "no symbol, import, or export has that name, and there is no debug information"
                .to_string(),
        );
        absent
            .not_recorded
            .push("whether it was inlined, dropped by the linker, or never compiled in");
        absent.list(similar(program, symbols, sites, &dropped, name), limit);
        return Ok((absent, None));
    }
    if let Some((_, kinds)) = &declared {
        let pure = !kinds.is_empty() && kinds.iter().all(|k| k.kind.is_pure());
        let reason = if pure {
            "declared pure virtual, which needs no code: none is in the image"
        } else {
            "declared, with no code in the image"
        };
        let mut absent = Absent::new(Why::Declared, reason.to_string());
        if !debug.recorded().functions {
            absent.not_recorded.push(NO_FUNCTIONS);
        }
        if !pure {
            absent.not_recorded.push(if debug.pdb().is_some() {
                PDB_DROPS
            } else {
                "whether it was ever compiled"
            });
        }
        return Ok((absent, declared));
    }
    let types = types::answering(session, program, name)?;
    if let [one] = types.as_slice() {
        let reason = "a type, not a function or a datum".to_string();
        let mut absent = Absent::new(Why::Type, reason);
        absent.type_name = Some(one.clone());
        return Ok((absent, None));
    }
    if types.len() > 1 {
        let reason = format!(
            "no function or datum has the name, but {} types do: give more of it",
            types.len()
        );
        let mut absent = Absent::new(Why::Ambiguous, reason);
        absent.list(
            types.iter().map(|t| Match::of(What::Type, t)).collect(),
            limit,
        );
        return Ok((absent, None));
    }
    let mut absent = Absent::new(
        Why::Unrecorded,
        "no symbol, inlined copy, import, type, or declaration has that name".to_string(),
    );
    if !debug.recorded().functions {
        absent.not_recorded.push(NO_FUNCTIONS);
    }
    absent.not_recorded.push(if debug.pdb().is_some() {
        PDB_DROPS
    } else if program.image.macho().is_some() {
        "whether it was compiled, and dropped by the linker (a dSYM describes only what was kept)"
    } else {
        "whether a variable of the name was compiled, and dropped by the linker"
    });
    absent
        .not_recorded
        .push("macros, templates with no instance, and names in objects with no debug information");
    let mut matches = similar(program, symbols, sites, &dropped, name);
    let types = types::containing(session, program, last_part(name))?;
    matches.extend(types.iter().map(|t| Match::of(What::Type, t)));
    absent.list(matches, limit);
    Ok((absent, None))
}

/// The method of a file of bytecode at `path` that `name` is, if it has no
/// bytecode: its name, why it has none, and the class that declares it.
pub(super) fn bodiless(
    path: &Path,
    program: &Program<'_>,
    name: &str,
) -> Option<(String, Absent, String)> {
    let info = program.debug.bytecode()?;
    let method = method_named(info, name).ok().filter(|m| !m.has_code)?;
    let found = explained(path, info, method);
    let mut absent = Absent::new(Why::NoBytecode, found.reason);
    absent.native_definitions = found.definitions;
    let class = info.contents().classes[method.class as usize].name.clone();
    Some((method.name.clone(), absent, class))
}

/// What debug information without functions (lines alone) can't tell.
const NO_FUNCTIONS: &str = "whether it was inlined: the debug information describes no functions";

/// What a PDB can't tell of what isn't in the image.
const PDB_DROPS: &str = "whether it was compiled, and dropped by the linker (/OPT:REF): a PDB \
                         describes only what was kept";

impl Absent {
    fn new(why: Why, reason: String) -> Self {
        Self {
            why,
            reason,
            not_recorded: Vec::new(),
            inlined_copies: None,
            native_definitions: Vec::new(),
            type_name: None,
            match_count: 0,
            matches: Vec::new(),
        }
    }

    fn list(&mut self, mut matches: Vec<Match>, limit: usize) {
        matches.sort();
        matches.dedup();
        self.match_count = matches.len();
        matches.truncate(limit);
        self.matches = matches;
    }
}

impl Match {
    fn of(what: What, name: &str) -> Self {
        Match {
            what,
            name: name.to_string(),
            address: None,
        }
    }

    fn symbol(program: &Program<'_>, s: &Symbol) -> Self {
        Match {
            what: if is_code(s.kind) {
                What::Function
            } else {
                What::Data
            },
            name: s.name.clone(),
            address: Some(Address(program.image.shown_address(s.addr))),
        }
    }
}

fn plural(n: u64, one: &str, many: &str) -> String {
    format!("{n} {}", if n == 1 { one } else { many })
}

/// The symbols that answer to `name`, each name once.
fn answering(program: &Program<'_>, symbols: &[Symbol], name: &str) -> Vec<Match> {
    let mut lookup = Lookup::new(name);
    lookup.offer_names(symbols, |s| &s.name, |i| &symbols[i]);
    let found = lookup.all();
    found.iter().map(|s| Match::symbol(program, s)).collect()
}

/// The functions the linker dropped the code of, as DWARF shows them:
/// demangled, and whether code that was kept calls it.
struct Dropped(Vec<(String, bool)>);

impl Dropped {
    fn read(program: &Program<'_>) -> Self {
        // (None of a PDB, which describes only what was kept: PDB_DROPS says so.)
        let found = program.debug.discarded_functions();
        let found = found.ok().flatten().unwrap_or_default();
        let mut demangler = turbonop_demangle::Demangler::new();
        let prefix = program.image.symbol_prefix();
        let shown = |n: &String| {
            let name = demangler.source_name(n, turbonop_demangle::msvc::flags::NO_PTR64, prefix);
            (name, found.called.binary_search(n).is_ok())
        };
        Dropped(found.dropped.iter().map(shown).collect())
    }

    /// Those that answer to `name`.
    fn answering(&self, name: &str) -> Vec<&(String, bool)> {
        let mut lookup = Lookup::new(name);
        lookup.offer_names(&self.0, |one| &one.0, |i| &self.0[i]);
        lookup.all()
    }
}

/// How its class declares the member function `name`, if one does: with
/// its scope, or (if just one class's answers to it) without.
fn declaration(program: &Program<'_>, name: &str) -> Declaration {
    let classes = program.classes().ok()?;
    let exactly = method_of(&program.debug, &classes, name).filter(|(_, kinds)| !kinds.is_empty());
    if exactly.is_some() {
        return exactly;
    }
    let mut ids: HashMap<String, u64> = HashMap::new();
    let mut lookup = Lookup::new(name);
    // (Only what could answer is spelled out: a program has many methods.)
    let last = last_part(name);
    for class in classes.all() {
        for method in class.methods.iter().filter(|m| m.name.starts_with(last)) {
            let whole = format!("{}::{}", class.name, method.name);
            let next = ids.len() as u64;
            let id = *ids.entry(whole.clone()).or_insert(next);
            lookup.offer(id, &whole, || whole.clone());
        }
    }
    let whole = lookup.take().ok()?;
    method_of(&program.debug, &classes, &whole).filter(|(_, kinds)| !kinds.is_empty())
}

/// Which other library has `name`, if the image imports or forwards it.
fn elsewhere(program: &Program<'_>, name: &str) -> Option<String> {
    let image = &program.image;
    let prefix = image.symbol_prefix();
    let mut demangler = turbonop_demangle::Demangler::new();
    let mut shown = |n: &[u8]| {
        demangler.source_name(
            &String::from_utf8_lossy(n),
            turbonop_demangle::msvc::flags::NO_PTR64,
            prefix,
        )
    };
    let mut ids: HashMap<String, u64> = HashMap::new();
    let mut lookup = Lookup::new(name);
    let mut offer = |spelled: String, reason: String| {
        let next = ids.len() as u64;
        let id = *ids.entry(spelled.clone()).or_insert(next);
        lookup.offer(id, &spelled, || reason);
    };
    for s in image.placement().into_iter().flat_map(|p| &p.symbols) {
        let reason = if s.common {
            "a common symbol of this object: the linker allocates it, once for all the objects that have it"
        } else {
            "this object refers to it, and doesn't define it: another object or a library does"
        };
        offer(shown(s.name), reason.to_string());
    }
    for slot in image.import_slots() {
        let Imported::Name(n) = slot.imported else {
            continue;
        };
        let from = slot.library.map_or_else(
            || "another library (its loader finds which)".to_string(),
            |l| String::from_utf8_lossy(l).into_owned(),
        );
        let when = if slot.delayed {
            " when it is first called"
        } else {
            ""
        };
        offer(
            shown(n),
            format!("imported from {from}{when}: that has its code"),
        );
    }
    for export in image.exports() {
        if let (Some(n), ExportTarget::Forwarder(to)) = (&export.name, &export.target) {
            let to = String::from_utf8_lossy(to);
            offer(
                shown(n),
                format!("exported, and forwarded to {to}: that has its code"),
            );
        }
    }
    lookup.take().ok()
}

/// `name`'s last part, without its scope, template arguments, or
/// parameters.
fn last_part(name: &str) -> &str {
    let unqualified = strip_parameters(name).trim();
    let last = members::scopes(name)
        .first()
        .and_then(|s| unqualified.strip_prefix(*s))
        .map_or(unqualified, |r| r.trim_start_matches(':'));
    if last.starts_with("operator") {
        return last;
    }
    last.split('<').next().unwrap_or(last)
}

/// What has `name` in its name (any case), of what the image and its debug
/// information name.
fn similar(
    program: &Program<'_>,
    symbols: &[Symbol],
    sites: &InlineSites,
    dropped: &Dropped,
    name: &str,
) -> Vec<Match> {
    let matching = |needle: &str| -> Vec<Match> {
        let needle = needle.to_lowercase();
        let has = |n: &str| n.to_lowercase().contains(&needle);
        let mut out: Vec<Match> = symbols
            .iter()
            .filter(|s| is_code(s.kind) || matches!(s.kind, SymbolKind::Data | SymbolKind::Public))
            // (A part of a function is not another of like name.)
            .filter(|s| s.kind != SymbolKind::SeparatedBlock)
            .filter(|s| has(&s.name))
            .map(|s| Match::symbol(program, s))
            .collect();
        let known: std::collections::HashSet<String> = out.iter().map(|m| m.name.clone()).collect();
        let new = |n: &str| has(n) && !known.contains(n);
        let inlined = sites.inlinees.iter().filter(|n| new(n));
        out.extend(inlined.map(|n| Match::of(What::Inlined, n)));
        let dropped = dropped.0.iter().filter(|(n, _)| new(n));
        out.extend(dropped.map(|(n, _)| Match::of(What::Discarded, n)));
        out
    };
    // The whole name, else its last part (`_Emplace_reallocate` of a
    // template's member, its arguments spelled otherwise).
    let whole = strip_parameters(name).trim();
    let out = if whole.is_empty() {
        Vec::new()
    } else {
        matching(whole)
    };
    let last = last_part(name);
    if out.is_empty() && last.len() >= 3 {
        return matching(last);
    }
    out
}

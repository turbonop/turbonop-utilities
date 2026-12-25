//! What modules load by name as they run (`LoadLibrary`, `dlopen`), and the
//! symbols they look up in it: found by the loader's rules, as what they link
//! is, and in the graph by an edge of its own kind ([`DepKind::RunTime`]).
//!
//! The names are the caller's to find, in the modules' code
//! ([`crate::analyze_running`]). What they come to is added when all else is
//! known: it changes nothing of whether the program starts, and what isn't
//! found is no problem of its. What it loads in turn is read only if asked
//! for ([`crate::Options::follow_run_time`]).

use std::collections::{HashMap, HashSet, VecDeque};
use std::path::Path;

use turbonop_image::Format;
use turbonop_macho::SliceChoice;

use crate::{Ctx, Dep, DepKind, Import, ImportStatus, bytecode, elf, macho, pe, wasm};

/// A module whose code is to be read for the names it loads.
#[derive(Clone, Copy, Debug)]
pub struct Subject<'a> {
    /// Its file.
    pub path: &'a Path,
    /// Which image of it, if it is a universal file.
    pub slice: SliceChoice,
}

/// What a module loads and looks up by name as it runs, as far as its file
/// shows.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RunTime {
    /// Its calls, and the names those whose own isn't known may be given.
    pub calls: Vec<Call>,
    /// The functions that load or look up a name that it has, though no call
    /// of them was found.
    pub uncalled: Vec<String>,
    /// Why its calls couldn't be read, if they couldn't.
    pub unread: Option<String>,
}

/// What a call does with its name.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Does {
    /// Loads the library.
    Loads,
    /// Finds the library, if it is loaded already.
    Finds,
    /// Finds a loaded bundle by its identifier, which names no file.
    FindsBundle,
    /// Looks a symbol up.
    LooksUp,
}

impl Does {
    const ALL: [Does; 4] = [Does::Loads, Does::Finds, Does::FindsBundle, Does::LooksUp];

    /// A word for it.
    pub fn name(self) -> &'static str {
        match self {
            Does::Loads => "loads",
            Does::Finds => "finds",
            Does::FindsBundle => "finds-bundle",
            Does::LooksUp => "looks-up",
        }
    }

    /// The one that `name` is ([`Does::name`]).
    pub fn named(name: &str) -> Option<Does> {
        Does::ALL.into_iter().find(|d| d.name() == name)
    }
}

/// How a call's name is known.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Known {
    /// It passes this constant whenever it is made.
    Certain,
    /// It passes this constant by all the code read.
    Likely,
    /// No call is seen to pass it: it is where a call whose name isn't known
    /// may take it from.
    Possible,
    /// It isn't: computed as the program runs, or read from memory that
    /// changes.
    Unknown,
}

impl Known {
    const ALL: [Known; 4] = [
        Known::Certain,
        Known::Likely,
        Known::Possible,
        Known::Unknown,
    ];

    /// A word for it.
    pub fn name(self) -> &'static str {
        match self {
            Known::Certain => "certain",
            Known::Likely => "likely",
            Known::Possible => "possible",
            Known::Unknown => "unknown",
        }
    }

    /// The one that `name` is ([`Known::name`]).
    pub fn named(name: &str) -> Option<Known> {
        Known::ALL.into_iter().find(|k| k.name() == name)
    }
}

/// What a symbol is looked up in.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Of {
    /// What the call at this address gave.
    Call(u64),
    /// The program itself.
    Program,
    /// Every library loaded.
    All,
    /// Not known.
    Unknown,
}

/// A call that loads a library, finds one, or looks a symbol up.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Call {
    /// What it does.
    pub does: Does,
    /// The function called (none: a possible name, which no call is seen to
    /// pass).
    pub routine: Option<String>,
    /// Where it is; of a possible name, where that is.
    pub address: u64,
    /// The function that makes it.
    pub function: Option<String>,
    /// The module's own function it calls, that passes the name on, if it
    /// is through one.
    pub through: Option<String>,
    /// The library's name, or the symbol's, if it is known.
    pub name: Option<String>,
    /// The symbol's number, if it is looked up by that.
    pub ordinal: Option<u16>,
    /// How the name is known.
    pub known: Known,
    /// The flags that say how the library is looked for (none: not known,
    /// or it takes none).
    pub flags: Option<u32>,
    /// Whether it takes flags that aren't known: a search by the usual ones
    /// was made.
    pub unknown_flags: bool,
    /// Of a symbol: what it is looked up in.
    pub of: Option<Of>,
    /// The dependency it comes to, an index into [`crate::Module::deps`].
    /// (None: not known, or, of one only found, not loaded by anything else
    /// here.)
    pub dep: Option<usize>,
}

impl RunTime {
    /// How the name of the dependency `dep` is known: the best any call has
    /// it.
    pub fn known(&self, dep: usize) -> Option<Known> {
        let calls = self.calls.iter().filter(|c| c.dep == Some(dep));
        calls
            .filter(|c| c.does != Does::LooksUp)
            .map(|c| c.known)
            .min()
    }
}

/// What finds the names a module loads.
pub type Names<'n> = &'n mut dyn FnMut(&Subject<'_>) -> RunTime;

/// The most calls kept of a module.
const MAX_CALLS: usize = 1 << 16;

/// `RTLD_NOLOAD`: only one loaded already.
fn only_finds(format: Format, flags: Option<u32>) -> bool {
    flags.is_some_and(|f| match format {
        Format::Elf => f & 4 != 0,
        Format::MachO => f & 0x10 != 0,
        _ => false,
    })
}

/// Adds what the graph's own modules (not the system's, unless asked for)
/// load by name: by `names`.
pub(crate) fn extend(ctx: &mut Ctx<'_>, names: Names<'_>) {
    let linked = ctx.graph.modules.len();
    ctx.started = crate::process::startup(&ctx.graph).into_iter().collect();
    let own = |ctx: &Ctx<'_>, m: usize| ctx.options.system || !ctx.graph.modules[m].system;
    let mut queue: VecDeque<usize> = (0..linked).filter(|&m| own(ctx, m)).collect();
    while let Some(m) = queue.pop_front() {
        let Some(found) = ctx.loaded[m].as_ref().and_then(|l| {
            let slice = match l.arch.as_ref().and_then(crate::search::Arch::cputype) {
                Some((c, s)) => SliceChoice::Architecture(c, s),
                None => ctx.options.slice,
            };
            let path = ctx.graph.modules[m].status.path()?;
            Some(names(&Subject { path, slice }))
        }) else {
            continue;
        };
        let new = calls(ctx, m, found);
        if ctx.options.follow_run_time {
            let first = ctx.graph.modules.len();
            let new: Vec<usize> = new.into_iter().filter(|&t| own(ctx, t)).collect();
            queue.extend(new.iter().copied());
            queue.extend(ctx.follow(new));
            debug_assert!(ctx.graph.modules.len() >= first);
        } else if matches!(ctx.format, Format::Bytecode(_)) {
            // (All that it loads is loaded by name: what those need is as
            // much its own.)
            ctx.follow(new);
        }
    }
    let new = linked..ctx.graph.modules.len();
    if ctx.options.follow_run_time && ctx.options.symbols {
        match ctx.format {
            Format::Pe => pe::check_loaded_later(ctx, new.start),
            Format::Elf => elf::check_loaded_later(ctx, new.start),
            Format::MachO => macho::check_modules(ctx, new.clone()),
            Format::Wasm | Format::Coff | Format::Bytecode(_) | Format::Bitcode => {}
        }
    }
    for m in new.clone() {
        if ctx.loaded[m].is_some() && ctx.graph.modules[m].exports == 0 {
            ctx.graph.modules[m].exports = match ctx.format {
                Format::Pe => pe::exports_count(ctx, m),
                Format::Elf => elf::exports_count(ctx, m),
                Format::MachO => macho::exports_count(ctx, m),
                Format::Wasm => wasm::exports_count(ctx, m),
                Format::Bytecode(_) => bytecode::exports_count(ctx, m),
                Format::Coff | Format::Bitcode => 0,
            };
        }
    }
    if ctx.options.symbols {
        for m in 0..ctx.graph.modules.len() {
            symbols(ctx, m);
        }
    }
    if ctx.options.follow_run_time {
        ctx.problems(new.start);
    }
}

/// Module `m`'s calls, each with what it comes to; the modules new to the
/// graph.
fn calls(ctx: &mut Ctx<'_>, m: usize, mut found: RunTime) -> Vec<usize> {
    let mut new = Vec::new();
    if found.calls.len() > MAX_CALLS {
        ctx.note(format!(
            "{} makes {} calls that load libraries or look symbols up by name: only the first \
             {MAX_CALLS} are here",
            ctx.graph.modules[m].name,
            found.calls.len()
        ));
        found.calls.truncate(MAX_CALLS);
    }
    // (A library loaded, by where; then what is looked up in it.)
    let mut at: HashMap<u64, Option<usize>> = HashMap::new();
    for call in &mut found.calls {
        let Some(name) = &call.name else { continue };
        if matches!(call.does, Does::LooksUp | Does::FindsBundle) {
            continue;
        }
        // (Its version isn't here: the way a library is looked for is.)
        ctx.flags = call.flags;
        let loads = call.does == Does::Loads && !only_finds(ctx.format, call.flags);
        let module = if loads {
            let (module, is_new) = ctx.find(m, name, DepKind::RunTime);
            if is_new {
                new.push(module);
            }
            Some(module)
        } else {
            ctx.found_already(m, name)
        };
        ctx.flags = None;
        call.dep = module.map(|module| {
            let same = |n: &str| {
                if ctx.format == Format::Pe {
                    n.eq_ignore_ascii_case(name)
                } else {
                    n == name
                }
            };
            let deps = &mut ctx.graph.modules[m].deps;
            let known = deps
                .iter()
                .position(|d| d.kind == DepKind::RunTime && d.module == module && same(&d.name));
            known.unwrap_or_else(|| {
                deps.push(Dep {
                    name: name.clone(),
                    kind: DepKind::RunTime,
                    module,
                    imports: Vec::new(),
                });
                deps.len() - 1
            })
        });
        at.insert(call.address, call.dep);
    }
    let mut seen: HashSet<(usize, Option<String>, Option<u16>)> = HashSet::new();
    for call in &mut found.calls {
        let (Does::LooksUp, Some(Of::Call(address))) = (call.does, call.of) else {
            continue;
        };
        call.dep = at.get(&address).copied().flatten();
        let Some(dep) = call.dep else { continue };
        if call.name.is_none() && call.ordinal.is_none() {
            continue;
        }
        // (macOS's symbols have a `_` that dlsym's names don't.)
        let name = call.name.as_ref().map(|n| match ctx.format {
            Format::MachO => format!("_{n}"),
            _ => n.clone(),
        });
        if seen.insert((dep, name.clone(), call.ordinal)) {
            ctx.graph.modules[m].deps[dep].imports.push(Import {
                name,
                ordinal: call.ordinal,
                version: None,
                weak: true,
                status: ImportStatus::Unchecked,
            });
        }
    }
    ctx.graph.modules[m].run_time = Some(found);
    new
}

/// Checks the symbols module `m` looks up against what the libraries export.
fn symbols(ctx: &mut Ctx<'_>, m: usize) {
    for d in 0..ctx.graph.modules[m].deps.len() {
        let dep = &mut ctx.graph.modules[m].deps[d];
        let target = dep.module;
        if dep.kind != DepKind::RunTime || dep.imports.is_empty() || ctx.loaded[target].is_none() {
            continue;
        }
        let mut imports = std::mem::take(&mut dep.imports);
        for i in &mut imports {
            i.status = match ctx.format {
                Format::Pe => pe::lookup(ctx, target, i, DepKind::DelayForwarder),
                _ => i
                    .name
                    .as_deref()
                    .map_or(ImportStatus::Unchecked, |n| looked_up(ctx, target, n)),
            };
        }
        ctx.graph.modules[m].deps[d].imports = imports;
    }
}

/// Whether `dlsym` finds `symbol` in module `m`: in it, or in what it loads
/// in turn.
fn looked_up(ctx: &Ctx<'_>, m: usize, symbol: &str) -> ImportStatus {
    let mut seen = HashSet::from([m]);
    let mut queue = VecDeque::from([m]);
    let mut unread = false;
    while let Some(m) = queue.pop_front() {
        let has = match ctx.format {
            Format::Elf => elf::has_symbol(ctx, m, symbol),
            Format::MachO => macho::has_symbol(ctx, m, symbol),
            Format::Wasm => wasm::has_symbol(ctx, m, symbol),
            Format::Pe | Format::Coff | Format::Bytecode(_) | Format::Bitcode => None,
        };
        match has {
            Some(true) => return ImportStatus::Found,
            Some(false) => {}
            None => unread = true,
        }
        // (What a WebAssembly library needs has its own.)
        let module = &ctx.graph.modules[m];
        unread |= !module.followed && ctx.format != Format::Wasm;
        let deps = module.deps.iter().filter(|d| !d.kind.later());
        queue.extend(deps.map(|d| d.module).filter(|t| seen.insert(*t)));
    }
    if unread {
        ImportStatus::Unchecked
    } else {
        ImportStatus::Missing
    }
}

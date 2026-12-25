//! ELF: the interpreter, `DT_NEEDED`, filters and preloaded libraries, the
//! library search as the program's C library does it, and undefined symbols
//! and versions against what the loaded objects define.
//!
//! glibc's rules and musl's differ. Both are from their documentation and
//! from running them (glibc 2.43, musl 1.2.5, x86-64) over programs of our
//! own, one for each rule:
//!
//! - glibc: a library already loaded whose `DT_SONAME`, or the name it was
//!   loaded by, is the name asked for, wherever it is from; else `DT_RPATH`
//!   (the loading object's, then its loaders', none of them where it has a
//!   `DT_RUNPATH`), `LD_LIBRARY_PATH`, `DT_RUNPATH`, `/etc/ld.so.cache`, and
//!   the directories built into the loader; in each, the processor's
//!   `glibc-hwcaps` directories first. A file for another machine is passed
//!   over; one that isn't ELF ends the search.
//! - musl: `LD_LIBRARY_PATH`, the run paths (either tag) of the loading
//!   object and of all its loaders, then `/etc/ld-musl-<machine>.path`, or
//!   the directories built in. The first file there is taken, whatever it
//!   is. The C library's own names are the loader itself.
//!
//! Android's are as `android` has them; what glibc and musl do on machines
//! that weren't tried is from docs/loader-questions.md (12 and 15).

use std::cell::OnceCell;
use std::collections::HashMap;
use std::path::{Path, PathBuf};

use turbonop_elf::Elf;
use turbonop_elf::{
    DynamicTag, FileType, SectionType, SegmentType, SymbolBinding, SymbolVisibility,
    dynamic_flags_1, section_index,
};
use turbonop_elf_image::ImageFile;
use turbonop_elf_image::ld_cache;
use turbonop_image::{AnyImage, Format, ImageView};

use crate::order::{Searched, Step, Taken};
use crate::search::Reject;
use crate::{
    Ctx, DepKind, Found, Import, ImportStatus, Loaded, ModuleFile, Resolved, Status, Wanted,
};

mod android;
mod configuration;
mod file;
mod found;
mod places;
mod refusals;
mod symbols;
mod tokens;

use configuration::{built_in, cache, levels, read_text};
pub(crate) use configuration::{is_level, level_names};
pub(crate) use file::{CLibrary, File, c_library, glibc_version, is_executable};
use file::{Dynamic, Links, file, symbols_of};
pub(crate) use found::{for_other_processors, resolve};
pub(crate) use places::searched;
use places::{Place, places};
pub(crate) use refusals::refusals;
pub(crate) use symbols::{check, check_loaded_later, exports_count, has_symbol, users};
use tokens::{expand, expand_from, origin, origin_of};

/// The most rpath entries and `ld.so.conf` directories searched.
const MAX_DIRS: usize = 1 << 12;

/// An object's own name (`DT_SONAME`).
fn soname<'d>(image: &ImageFile<'d>) -> Option<&'d [u8]> {
    let entries = image.dynamic();
    let at = entries.iter().find(|d| d.tag == DynamicTag::SONAME)?.value;
    image.dynamic_string(&entries, at)
}

/// Whose rules find an image's libraries.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Rules {
    /// glibc's (and, unknown, another's: the most common).
    Glibc,
    Musl,
    Bionic,
}

/// The program given for a library: whose run paths are searched for what
/// the library needs, and whose loader does it.
struct Program {
    /// The directory it is in, links followed.
    origin: Option<PathBuf>,
    dynamic: Dynamic,
}

/// What the search keeps.
#[derive(Default)]
pub(crate) struct State {
    program: Option<Program>,
    rules: Option<Rules>,
    /// `/etc/ld.so.cache`, once read (`None` in it: there is none).
    cache: Option<Option<Vec<Cached>>>,
    /// The directories `/etc/ld.so.conf` names, once read.
    conf: Option<Vec<PathBuf>>,
    /// The directories built into the loader, once read, as it names them.
    built_in: Option<Vec<String>>,
    /// The modules loaded, by the names that find them again: those they
    /// were loaded by, and (glibc's) their `DT_SONAME`s.
    names: HashMap<String, usize>,
    /// Android's linker's own.
    android: android::State,
}

impl State {
    /// The state of a search, the program given read.
    pub fn new(ctx: &mut Ctx<'_>) -> Self {
        let Some(path) = &ctx.options.program else {
            return State::default();
        };
        let map = turbonop_mmap::Mmap::open_named(path).ok();
        let image = map.as_ref().and_then(|m| AnyImage::parse(m).ok());
        let links = Links::read(image.as_ref());
        if !links.executable {
            ctx.note(format!("{} isn't an ELF program", path.display()));
            return State::default();
        }
        State {
            program: Some(Program {
                origin: origin_of(path, true),
                dynamic: links.dynamic,
            }),
            ..State::default()
        }
    }
}

/// A library of the cache: see [`ld_cache::CachedLibrary`].
#[derive(Clone)]
struct Cached {
    name: String,
    path: String,
    kind: u32,
    level: Option<String>,
}

/// Whose rules find the root's libraries: by its interpreter, or (a
/// library's) the C library it needs.
fn rules(ctx: &mut Ctx<'_>) -> Rules {
    if let Some(r) = ctx.elf.rules {
        return r;
    }
    let r = match c_library(ctx) {
        CLibrary::Musl => Rules::Musl,
        CLibrary::Bionic => Rules::Bionic,
        CLibrary::Glibc(_) | CLibrary::Other => Rules::Glibc,
    };
    ctx.elf.rules = Some(r);
    r
}

/// The module of the program's interpreter, if it was looked for.
fn interpreter(ctx: &Ctx<'_>) -> Option<usize> {
    let d = ctx.graph.modules.first()?.deps.first()?;
    (d.kind == DepKind::Interpreter).then_some(d.module)
}

/// What module `m` loads: its interpreter and the preloaded libraries (the
/// root's), the libraries it is a filter for, and its needed ones.
pub(crate) fn wanted(ctx: &mut Ctx<'_>, m: usize) -> Vec<Wanted> {
    let rules = rules(ctx);
    let Some(f) = file(ctx, m) else {
        return Vec::new();
    };
    let d = &f.dynamic;
    let mut out = Vec::new();
    let mut want = |names: &[String], kind: DepKind| {
        out.extend(names.iter().map(|name| Wanted {
            name: name.clone(),
            kind,
            imports: Vec::new(),
        }));
    };
    if m == 0 {
        want(d.interp.as_slice(), DepKind::Interpreter);
        if rules == Rules::Glibc && d.interp.is_some() {
            want(&preloaded(ctx), DepKind::Preload);
            want(&d.audits, DepKind::Audit);
        }
    }
    if rules == Rules::Glibc {
        want(&d.filters, DepKind::Filter);
        want(&d.auxiliaries, DepKind::Auxiliary);
    }
    want(&d.needed, DepKind::Needed);
    out
}

/// The libraries `/etc/ld.so.preload` names (glibc's: loaded into every
/// program, before what it needs).
fn preloaded(ctx: &Ctx<'_>) -> Vec<String> {
    let Some(text) = rooted(ctx, "/etc/ld.so.preload").and_then(|p| read_text(ctx, &p)) else {
        return Vec::new();
    };
    text.lines()
        .map(|l| l.split('#').next().unwrap_or(""))
        .flat_map(|l| l.split([' ', '\t', ':']))
        .filter(|n| !n.is_empty())
        .take(MAX_DIRS)
        .map(str::to_string)
        .collect()
}

/// `path` under the system root (`None` without one).
fn rooted(ctx: &Ctx<'_>, path: &str) -> Option<PathBuf> {
    let root = ctx.sysroot.as_ref()?;
    Some(root.join(path.trim_start_matches('/')))
}

/// The module `name` is already loaded as, as the loader finds one again
/// before it looks for a file.
pub(crate) fn already(
    ctx: &mut Ctx<'_>,
    loader: usize,
    name: &str,
    kind: DepKind,
) -> Option<usize> {
    if matches!(kind, DepKind::Interpreter | DepKind::Audit) || name.contains('/') {
        return None;
    }
    if rules(ctx) == Rules::Bionic {
        return android::already(ctx, loader, name);
    }
    if rules(ctx) == Rules::Musl {
        // (musl's loader is its C library, by any of these names.)
        let own = ["c", "pthread", "rt", "m", "dl", "util", "xnet"];
        let is_own = name
            .strip_prefix("lib")
            .and_then(|n| n.split_once('.'))
            .is_some_and(|(n, _)| own.contains(&n));
        if is_own && let Some(i) = interpreter(ctx) {
            return Some(i);
        }
        return ctx.elf.names.get(name).copied();
    }
    let name = if name.contains('$') {
        expand_name(ctx, loader, name)
    } else {
        name.to_string()
    };
    ctx.elf.names.get(&name).copied()
}

/// Records the names module `m`, just loaded by `name`, is found again by.
pub(crate) fn loaded(ctx: &mut Ctx<'_>, m: usize, name: &str, kind: DepKind) {
    // (An audit library is loaded apart, for the loader's own use.)
    if kind == DepKind::Audit {
        return;
    }
    if rules(ctx) == Rules::Bionic {
        // (The linker is found apart.)
        if kind != DepKind::Interpreter {
            android::loaded(ctx, m, name);
        }
        return;
    }
    if rules(ctx) != Rules::Musl
        && let Some(soname) = file(ctx, m).and_then(|f| f.dynamic.soname.clone())
    {
        ctx.elf.names.entry(soname).or_insert(m);
    }
    if !name.contains('/') {
        ctx.elf.names.entry(name.to_string()).or_insert(m);
    }
}

/// A plain name, its `$LIB` and the like replaced.
fn expand_name(ctx: &mut Ctx<'_>, m: usize, name: &str) -> String {
    match expand(ctx, m, name) {
        Some(p) if name.starts_with("$ORIGIN") || name.starts_with("${ORIGIN}") => {
            p.to_string_lossy().into_owned()
        }
        _ => name.to_string(),
    }
}

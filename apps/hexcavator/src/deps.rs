//! `hexcavator deps`: what an executable or library loads, found as its loader
//! would find it (see `turbonop_deps`), and what's missing.

use crate::options::{self, Arguments, OptionSpec, Outcome};
use std::fmt::Write as _;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use turbonop_deps::{Built, DepKind, Graph, ImportStatus, Need, Severity, Status};
use turbonop_explore::Session;
use turbonop_explore::deps::{self, Request, Response};

pub(crate) const ABOUT: &str = "\
What an executable or library (PE, ELF, Mach-O, WebAssembly) loads, as a
tree: each library it names, where its platform's loader would find it,
what that loads, and what's missing (libraries, and the symbols imported
from them). Nothing is loaded or run: files are read.

First, whether it loads; then what its process gets and needs, by the marks
of every module it starts with: one unmarked library can turn a protection
off for all of them (shadow stacks, a stack that isn't executable), or only
for itself (Control Flow Guard). --protections says which modules, what loads
them, and what a library loaded later does.

Then the tree (a module's own only where it first appears), and what's
wrong. --modules lists each module once instead, those the program needs
most first, with what its file says of it; --exports, what a library
exports, and which modules use each.

  PE: API sets by the API set schema; files of the side-by-side assemblies
      that manifests name (WinSxS, or beside the program); a DLL of the name
      loaded already; known DLLs; <program>.local; the program's directory,
      the system directory (System32; SysWOW64 or SysArm32 for 32-bit
      images), System, the Windows directory, then the -L directories (and
      PATH, on Windows), or those a module's /DEPENDENTLOADFLAG names;
      forwarded exports followed.
  ELF: as the program's C library looks. glibc: a library loaded already
      by that name or DT_SONAME; rpath, the -L directories (as
      LD_LIBRARY_PATH), runpath, ld.so.cache (ld.so.conf's directories
      where the system has none), the loader's built-in directories, in each
      the processor's glibc-hwcaps first (--cpu); /etc/ld.so.preload;
      filters; $ORIGIN, $LIB. musl: the -L directories, run paths, its own
      path file or built-in directories.
  Mach-O: install names, @executable_path, @loader_path, @rpath; system
      libraries in the dyld shared cache.
  WebAssembly: its imports' modules, its host's (its runtime's, or
      JavaScript's) unless a module of the name is beside it or in the -L
      directories; dylink.0's needed libraries, there too.";

pub(crate) const OPTIONS: &[OptionSpec] = &[
    options::value(
        &["sysroot"],
        "<dir>",
        "the system: a Windows directory (PE), or the root of a Linux or macOS file system \
         (default: this host's, for its own format)",
    ),
    options::value(
        &["program"],
        "<file>",
        "the program that loads the library given: its directory, manifest, and run paths count",
    ),
    options::value(&["L"], "<dir>", "another directory to search (any number)").repeated(),
    options::value(
        &["cpu"],
        "<level>",
        "the processor's level, for libraries built for one (glibc-hwcaps): x86-64-v2, \
         x86-64-v3, x86-64-v4, power9, power10, z13 to z16 (default: the machine's baseline)",
    ),
    options::value(
        &["apiset"],
        "<file>",
        "the API set schema (apisetschema.dll; default: the system's)",
    ),
    options::flag(
        &["imports"],
        "list each library's imported symbols (missing ones marked)",
    ),
    options::value(&["depth"], "<n>", "how deep the tree goes (default: all)"),
    options::flag(
        &["apisets"],
        "list each API set (default: those of one host together)",
    ),
    options::flag(&["problems"], "only what's missing"),
    options::flag(
        &["modules"],
        "each module once: how much the program needs it, its version, when it was linked, its \
         checksum (recorded and real), subsystem, preferred base, size, and symbols",
    ),
    options::value(
        &["exports"],
        "<library>",
        "what the library (its name or path) exports, and which modules use each",
    ),
    options::flag(
        &["protections"],
        "only what the process gets and needs, with the modules without each protection, what \
         loads them, and what happens when a library is loaded later",
    ),
    options::flag(
        &["system"],
        "read what system libraries load too (and report their problems; default: they're \
         leaves, checked only for what they export)",
    ),
    options::flag(&["nosymbols"], "don't check imports against exports"),
    options::flag(&["json"], "the graph as JSON"),
];

/// How the graph is shown.
struct Shown {
    imports: bool,
    depth: usize,
    apisets: bool,
    problems: bool,
    protections: bool,
    modules: bool,
}

pub(crate) fn run(args: &Arguments, session: &Session) -> Outcome {
    let (sysroot, api_sets) = (args.path("sysroot"), args.path("apiset"));
    let program = args.path("program");
    let cpu = args.value("cpu");
    if let Some(level) = cpu.filter(|c| !turbonop_deps::is_processor_level(c)) {
        return Err(options::misused(format!(
            "--cpu {level}: not a processor level ({})",
            turbonop_deps::processor_levels()
                .collect::<Vec<_>>()
                .join(", ")
        )));
    }
    let request = Request {
        image: Path::new(args.one("image")?),
        sysroot: sysroot.as_deref(),
        program: program.as_deref(),
        directories: args.values("L").map(PathBuf::from).collect(),
        cpu,
        api_sets: api_sets.as_deref(),
        symbols: !args.has("nosymbols"),
        system: args.has("system"),
        facts: args.has("modules"),
    };
    if let Some(library) = args.value("exports") {
        let Some(found) = deps::exports(session, &request, library)? else {
            return Err(turbonop_explore::Error::NotFound(format!(
                "it loads no {library} that was found"
            ))
            .into());
        };
        return crate::out::answer(args, found, exports);
    }
    let shown = Shown {
        imports: args.has("imports"),
        depth: args.number("depth")?.unwrap_or(usize::MAX),
        apisets: args.has("apisets"),
        problems: args.has("problems"),
        protections: args.has("protections"),
        modules: args.has("modules"),
    };
    let found = deps::compute(session, &request)?;
    let loads = found.loads();
    let printed = crate::out::answer(args, found, |found| as_text(found, &shown))?;
    if !loads && printed == ExitCode::SUCCESS {
        return Ok(ExitCode::from(options::NO));
    }
    Ok(printed)
}

/// A path as its platform writes it: `\` for Windows images, `/` for the
/// others.
fn shown(path: &std::path::Path, pe: bool) -> String {
    let s = path.display().to_string();
    if pe {
        s.replace('/', "\\")
    } else {
        s.replace('\\', "/")
    }
}

/// How a module's status reads after its name.
fn where_is(status: &Status, pe: bool) -> String {
    let display = |p: &std::path::Path| shown(p, pe);
    match status {
        Status::Found { path, how } => format!("{}  ({})", display(path), how.describe()),
        Status::Missing { .. } => "NOT FOUND".into(),
        Status::ApiSetHostMissing { host, .. } => format!("API set: its host, {host}, NOT FOUND"),
        Status::WrongArch { path, arch } => {
            format!("WRONG ARCHITECTURE: {} is {arch}", display(path))
        }
        Status::Unreadable { path, why } => format!("UNREADABLE: {}: {why}", display(path)),
        Status::ApiSet {
            host: None,
            known: true,
        } => "API set, NO HOST on this system".into(),
        Status::ApiSet { .. } => {
            "API set (no schema to resolve it: give --sysroot or --apiset)".into()
        }
        Status::SharedCache => "(in the dyld shared cache)".into(),
        Status::Unsearched => "(a system library: not searched)".into(),
        Status::Host => "(the host's: its runtime, or JavaScript)".into(),
        Status::Assembly { dir } => format!("{}  (side-by-side assembly)", display(dir)),
        Status::Unknown { why } => format!("CAN'T BE TOLD: {why}"),
    }
}

/// A dependency's kind, as a tag (none for the usual one).
fn tag(kind: DepKind) -> &'static str {
    match kind {
        DepKind::DelayLoad => "  [delay-load]",
        DepKind::Forwarder => "  [forwarder]",
        DepKind::DelayForwarder => "  [forwarder, delay-loaded]",
        DepKind::Interpreter => "  [interpreter]",
        DepKind::Preload => "  [preloaded]",
        DepKind::Filter => "  [filter for]",
        DepKind::Auxiliary => "  [auxiliary filter for]",
        DepKind::Audit => "  [audit]",
        DepKind::WeakDylib => "  [weak]",
        DepKind::ReexportDylib => "  [re-export]",
        DepKind::LazyDylib => "  [lazy]",
        DepKind::UpwardDylib => "  [upward]",
        DepKind::Assembly => "  [assembly]",
        DepKind::OptionalAssembly => "  [optional assembly]",
        // (How most are loaded: unmarked.)
        DepKind::Import | DepKind::ApiSetHost | DepKind::Needed | DepKind::Dylib => "",
    }
}

/// Whether the graph is of PE images.
fn is_pe(g: &Graph) -> bool {
    g.modules.first().and_then(|m| m.format) == Some(turbonop_image::Format::Pe)
}

/// Whether it loads, in a line.
fn conclusion(found: &Response) -> String {
    let g = &found.graph;
    let errors = g
        .problems
        .iter()
        .filter(|p| p.severity == Severity::Error)
        .count();
    let what = if g.process.program {
        "The program"
    } else {
        "The library"
    };
    match found.outcome() {
        deps::Outcome::Loads => {
            format!("{what} loads: everything it starts with was found.")
        }
        deps::Outcome::Fails => format!(
            "{what} doesn't load: {}.",
            if errors == 1 {
                "1 error, below".to_string()
            } else {
                format!("{errors} errors, below")
            }
        ),
        deps::Outcome::Unknown => format!(
            "Whether it loads can't be told: nothing is known to be missing, but {} weren't \
             looked for.",
            match g
                .process
                .startup
                .iter()
                .filter(|&&m| g.modules[m].status.is_untold())
                .count()
            {
                1 => "1 module's files".to_string(),
                n => format!("{n} modules"),
            }
        ),
    }
}

/// What the process gets and needs, a line each; with `all`, the modules
/// too.
fn process(g: &Graph, all: bool, out: &mut String) {
    let process = &g.process;
    if process.protections.is_empty() && process.requirements.is_empty() {
        return;
    }
    let reasons = |list: &[turbonop_deps::process::Reason], out: &mut String| {
        for r in list.iter().filter(|_| all) {
            let way = g.way_to(r.module);
            let by: Vec<&str> = way
                .iter()
                .take(way.len().saturating_sub(1))
                .map(|&m| g.modules[m].name.as_str())
                .collect();
            let by = if by.is_empty() {
                String::new()
            } else {
                format!("  (loaded by {})", by.join(" > "))
            };
            let _ = writeln!(out, "      {}: {}{by}", g.modules[r.module].name, r.why);
        }
    };
    let _ = writeln!(
        out,
        "{}",
        if process.program {
            "Its process:"
        } else {
            "A process that loads it:"
        }
    );
    for p in &process.protections {
        let _ = writeln!(out, "  {}: {}; {}", p.name, p.verdict.describe(), p.why);
        reasons(&p.without, out);
        if let Some(later) = p.later.as_ref().filter(|_| all) {
            let _ = writeln!(out, "      A library loaded later: {later}");
        }
    }
    for r in &process.requirements {
        let _ = writeln!(out, "  Needs {}: {}; {}", r.name, r.needs, r.why);
        reasons(&r.by, out);
    }
}

fn as_text(found: &Response, a: &Shown) -> String {
    let g = &found.graph;
    let mut out = String::new();
    if a.protections {
        let _ = writeln!(out, "{}", conclusion(found).replace(", below", ""));
        process(g, true, &mut out);
        return out;
    }
    if a.modules {
        let _ = writeln!(out, "{}", conclusion(found).replace(", below", ""));
        modules(g, &mut out);
        return out;
    }
    if !a.problems {
        let _ = writeln!(out, "{}", conclusion(found));
        process(g, false, &mut out);
        out.push('\n');
        let root = &g.modules[0];
        let _ = writeln!(
            out,
            "{}  {} {}  {}",
            root.name,
            root.format.map_or("", turbonop_image::Format::name),
            root.arch.as_deref().unwrap_or(""),
            root.status
                .path()
                .map(|p| shown(p, is_pe(g)))
                .unwrap_or_default()
        );
        let mut shown = vec![None; g.modules.len()];
        shown[0] = Some(0);
        tree(g, a, 0, 1, &mut shown, &mut out);
    }
    if !g.problems.is_empty() {
        if !a.problems {
            out.push('\n');
        }
        let _ = writeln!(out, "Problems:");
        for p in &g.problems {
            let level = match p.severity {
                Severity::Error => "error",
                Severity::Warning => "warning",
            };
            let _ = writeln!(out, "  {level}: {}", p.message);
            if let Status::Missing { tried } | Status::ApiSetHostMissing { tried, .. } =
                &g.modules[p.module].status
                && !tried.is_empty()
            {
                let _ = writeln!(out, "    looked in: {}", list_dirs(tried, is_pe(g)));
            }
        }
    } else if a.problems {
        let _ = writeln!(
            out,
            "No problems: everything it loads was found, with what it imports."
        );
    }
    if !a.problems {
        for cycle in g.cycles() {
            const SHOWN: usize = 8;
            let names = cycle.iter().take(SHOWN);
            let names: Vec<&str> = names.map(|&m| g.modules[m].name.as_str()).collect();
            let more = match cycle.len().saturating_sub(SHOWN) {
                0 => String::new(),
                n => format!(", and {n} more (--json lists all)"),
            };
            let _ = writeln!(
                out,
                "note: these load each other, which is no error: {}{more}",
                names.join(", ")
            );
        }
    }
    for n in &g.notes {
        let _ = writeln!(out, "note: {n}");
    }
    out
}

/// Each module once, those needed most first, with what its file says of
/// it.
fn modules(g: &Graph, out: &mut String) {
    let needs = g.needs();
    let mut last = None;
    let mut order: Vec<usize> = (0..g.modules.len()).collect();
    order.sort_by_key(|&m| needs[m]);
    for m in order {
        let module = &g.modules[m];
        if last != Some(needs[m]) {
            last = Some(needs[m]);
            let _ = writeln!(
                out,
                "\n{}",
                match needs[m] {
                    Need::Root => "The file:",
                    Need::Required => "Needed to load:",
                    Need::Optional => "Loaded with it, but not needed:",
                    Need::Later => "Loaded when first used:",
                }
            );
        }
        let _ = writeln!(
            out,
            "  {}  {}",
            module.name,
            where_is(&module.status, is_pe(g))
        );
        let Some(f) = &module.facts else { continue };
        let mut says = vec![format!(
            "{} {}",
            module.format.map_or("", turbonop_image::Format::name),
            module.arch.as_deref().unwrap_or("")
        )];
        says.extend(f.version.as_ref().map(|v| format!("version {v}")));
        says.extend(
            f.own_name
                .as_ref()
                .filter(|n| **n != module.name)
                .map(|n| format!("calls itself {n}")),
        );
        says.extend(f.built.map(|b| match b {
            Built::At(t) => format!("linked {} UTC", turbonop_dump::time::iso_utc(u64::from(t))),
            Built::Reproducible(_) => "linked reproducibly (its time isn't recorded)".into(),
        }));
        says.extend(f.checksum.map(|c| match c.recorded {
            0 => "no checksum recorded".into(),
            r if r == c.real => format!("checksum {r:#x}, right"),
            r => format!("checksum {r:#x}, WRONG: its contents' is {:#x}", c.real),
        }));
        says.extend(f.subsystem.clone());
        says.extend(f.preferred_base.map(|b| format!("base {b:#x}")));
        says.push(match f.image_size {
            Some(memory) => format!("{} bytes, {memory} in memory", f.file_size),
            None => format!("{} bytes", f.file_size),
        });
        says.push(format!("{} exports", module.exports));
        let _ = writeln!(out, "      {}", says.join("; "));
        let _ = writeln!(
            out,
            "      symbols: {}",
            if f.symbols.is_empty() {
                "none but its exports".to_string()
            } else {
                f.symbols.join(", ")
            }
        );
    }
}

/// A library's exports: those used, by which modules; then the others.
fn exports(found: &deps::Exports) -> String {
    let mut out = String::new();
    let (used, unused): (Vec<_>, Vec<_>) =
        found.exports.iter().partition(|e| !e.used_by.is_empty());
    let _ = writeln!(
        out,
        "{}: {} exports, {} used by the modules read",
        found.name,
        found.exports.len(),
        used.len()
    );
    for (title, list) in [
        ("Used:", used),
        ("Not used (a program may look them up as it runs):", unused),
    ] {
        if !list.is_empty() {
            let _ = writeln!(out, "{title}");
        }
        for e in list {
            let name = match (&e.name, e.ordinal) {
                (Some(n), Some(o)) => format!("{n}  #{o}"),
                (Some(n), None) => n.clone(),
                (None, o) => format!("#{}", o.unwrap_or_default()),
            };
            let to = e.forwarded_to.as_ref();
            let to = to.map(|t| format!("  -> {t}")).unwrap_or_default();
            let by = if e.used_by.is_empty() {
                String::new()
            } else {
                format!("  by {}", e.used_by.join(", "))
            };
            let _ = writeln!(out, "  {name}{to}{by}");
        }
    }
    out
}

/// The directories of paths tried, in order, once each: the first few,
/// and how many more.
fn list_dirs(tried: &[PathBuf], pe: bool) -> String {
    const SHOWN: usize = 6;
    let mut dirs: Vec<String> = Vec::new();
    for t in tried {
        let d = t.parent().map(|d| shown(d, pe)).unwrap_or_default();
        if !dirs.contains(&d) {
            dirs.push(d);
        }
    }
    let more = dirs.len().saturating_sub(SHOWN);
    dirs.truncate(SHOWN);
    let mut s = dirs.join(", ");
    if more > 0 {
        s.push_str(&format!(", and {more} more (--json lists all)"));
    }
    s
}

/// Module `m`'s dependencies, at `depth`: each once (later, "above"),
/// API sets of one host together.
fn tree(
    g: &Graph,
    a: &Shown,
    m: usize,
    depth: usize,
    shown: &mut [Option<usize>],
    out: &mut String,
) {
    if depth > a.depth {
        return;
    }
    let pad = "  ".repeat(depth);
    let module = &g.modules[m];
    let mut grouped: Vec<(usize, Vec<&str>)> = Vec::new();
    for d in &module.deps {
        let t = &g.modules[d.module];
        // An API set whose host was found: with the others of that host.
        let api_set =
            turbonop_pe_image::apiset::is_api_set_name(&d.name) && t.status.path().is_some();
        if api_set && !a.apisets {
            match grouped.iter_mut().find(|(h, _)| *h == d.module) {
                Some((_, names)) => names.push(&d.name),
                None => grouped.push((d.module, vec![&d.name])),
            }
            continue;
        }
        let last = d.name.rsplit(['/', '\\']).next().unwrap_or(&d.name);
        let name = if last.eq_ignore_ascii_case(&t.name) || t.status.path().is_none() {
            d.name.clone()
        } else {
            format!("{} -> {}", d.name, t.name)
        };
        line(g, &pad, &name, d.module, d.kind, shown, out);
        imports(a, &pad, d, out);
        if shown[d.module].is_none() {
            shown[d.module] = Some(m);
            tree(g, a, d.module, depth + 1, shown, out);
        }
    }
    for (host, names) in grouped {
        let label = if names.len() == 1 {
            format!("{} -> {}", names[0], g.modules[host].name)
        } else {
            format!("{} API sets -> {}", names.len(), g.modules[host].name)
        };
        line(g, &pad, &label, host, DepKind::Import, shown, out);
        if shown[host].is_none() {
            shown[host] = Some(m);
            tree(g, a, host, depth + 1, shown, out);
        }
    }
}

fn line(
    g: &Graph,
    pad: &str,
    name: &str,
    target: usize,
    kind: DepKind,
    shown: &[Option<usize>],
    out: &mut String,
) {
    let t = &g.modules[target];
    let place = match shown[target] {
        // (Where its own are.)
        Some(0) if t.status.path().is_some() => "(above)".to_string(),
        Some(under) if t.status.path().is_some() => {
            format!("(above, under {})", g.modules[under].name)
        }
        _ => where_is(&t.status, is_pe(g)),
    };
    let _ = writeln!(out, "{pad}{name}  {place}{}", tag(kind));
}

/// An edge's imported symbols (with -imports).
fn imports(a: &Shown, pad: &str, d: &turbonop_deps::Dep, out: &mut String) {
    if !a.imports {
        return;
    }
    for i in &d.imports {
        let mark = match &i.status {
            ImportStatus::Missing if i.weak => "  (missing, weak)".to_string(),
            ImportStatus::Missing => "  MISSING".to_string(),
            ImportStatus::Forwarded(to) => format!("  -> {to}"),
            ImportStatus::Broken(to) => format!("  MISSING (forwarded to {to}, which isn't there)"),
            ImportStatus::Circular(to) => {
                format!("  MISSING (forwarded to {to}, and so back to itself)")
            }
            ImportStatus::Unfollowed(to) => format!("  -> {to} (not checked)"),
            _ => String::new(),
        };
        let _ = writeln!(out, "{pad}    {}{mark}", i.label());
    }
}

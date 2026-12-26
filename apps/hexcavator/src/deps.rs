//! `hexcavator deps`: what an executable or library loads, found as its loader
//! would find it (see `turbonop_deps`), and what's missing.

use crate::options::{self, Arguments, OptionSpec, Outcome};
use std::fmt::Write as _;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use turbonop_deps::order::Order;
use turbonop_deps::run_time::Known;
use turbonop_deps::{Built, DepKind, Graph, ImportStatus, Need, Severity, Status};
use turbonop_explore::Session;
use turbonop_explore::deps::{self, Request, Response};

mod compare;
mod csv;
mod run;
mod run_time;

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
      forwarded exports followed. A driver's: System32\\drivers, System32.
  ELF: as the program's C library looks. glibc: a library loaded already
      by that name or DT_SONAME; rpath, the -L directories (as
      LD_LIBRARY_PATH), runpath, ld.so.cache (ld.so.conf's directories
      where the system has none), the loader's built-in directories, in each
      the processor's glibc-hwcaps first (--cpu); /etc/ld.so.preload;
      filters; $ORIGIN, $LIB. musl: the -L directories, run paths, its own
      path file or built-in directories.
  Mach-O: install names, @executable_path, @loader_path, @rpath; system
      libraries in the dyld shared cache.
  .NET: the program's frameworks (its .runtimeconfig.json, and those that
      --dotnet-root has), with the runtime's own files; the assemblies it
      and its assemblies refer to: by the program's .deps.json (or all in
      its directory, without one) and the frameworks'. Of .NET Framework:
      binding redirects and publishers' policies, the global assembly
      cache, codeBase, the program's directory and its private paths. The
      native libraries methods are declared to be in (DllImport): in the
      directories .deps.json and the frameworks have them in, the
      assembly's own, then as LoadLibrary looks. Both are loaded when first
      used. With an assembly's --imports: its types, and native functions.
  Java and Android: the native libraries that bytecode gives
      System.loadLibrary or System.load, as --dynamic lists them (it is always
      on): in the package (an APK, an app bundle, an AAR, a JMOD), the first
      ABI's of those it has (and which others'), or the -L directories;
      with what each needs. What isn't there may be Android's own.
  WebAssembly: its imports' modules, its host's (its runtime's, or
      JavaScript's) unless a module of the name is beside it or in the -L
      directories; dylink.0's needed libraries, there too.

Another search order than the loader's, to see what would load: --order
reads one from a file, --search gives its steps, and --save-order writes
the one in effect. A line of the file is a step, the first taken first:
  directory <path>  that directory: a relative one from the file's; with
                    {program}, the program's, {system-root}, the system's
  default           the loader's steps that no other line names
  without <step>    leaves out one of the loader's
  <step>            takes one of the loader's there. PE: assemblies, loaded,
                    known-dlls, local, loading-dll, program, drivers, system,
                    system16, windows, given (-L), path. ELF: loaded, rpath,
                    given, runpath, cache, built-in. Mach-O: environment,
                    install-name, given.
                    WebAssembly: beside, given.
  # ...             a comment
(What if a directory came first: --search \"directory C:\\x\" --search default.)

--dynamic adds what the code of the program and its libraries (not the
system's) gives LoadLibrary, GetModuleHandle, GetProcAddress, dlopen, dlsym,
and their like: found by the same rules (a LoadLibraryEx's flags too), marked
in the tree, and listed call by call. Each says how it is known: the call
passes this constant; it does as far as can be seen (likely); a string that
looks like a library's name where a call's own name isn't known (possible); or
it isn't known, computed as the program runs. None is a problem of the
program's, found or not. (x86, x64, ARM64, RISC-V, LoongArch, and WebAssembly
code.) --follow-dynamic adds what those load in turn, and by name.

--save writes the graph, whole, to a file that this opens on any machine in
the program's place, without the files it names (--json's answer is one too).
After --, another program or saved graph to compare with: modules only one
has, another file or version by the same name, imports newly missing or no
longer, and protections changed (exit status 1 if anything differs).";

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
        &["order"],
        "<order>",
        "search in the order this file gives, not the loader's",
    ),
    options::value(
        &["search"],
        "<step>",
        "a step of a search order, as a line of --order's file (any number, the first first)",
    )
    .repeated(),
    options::output(
        &["save-order"],
        "write the search order in effect to a file, to change and give to --order",
    ),
    options::value(
        &["environment"],
        "<name=value>",
        "a variable of dyld's, for a Mach-O image (any number): DYLD_LIBRARY_PATH, \
         DYLD_FRAMEWORK_PATH, DYLD_FALLBACK_LIBRARY_PATH, DYLD_FALLBACK_FRAMEWORK_PATH, \
         DYLD_INSERT_LIBRARIES",
    )
    .repeated(),
    options::value(
        &["cpu"],
        "<level>",
        "the processor's level, for libraries built for one (glibc-hwcaps): x86-64-v2, \
         x86-64-v3, x86-64-v4, power9, power10, z13 to z16 (default: the machine's baseline)",
    ),
    options::value(
        &["apiset-schema"],
        "<file>",
        "the API set schema (apisetschema.dll; default: the system's)",
    ),
    options::value(
        &["dotnet-root"],
        "<dir>",
        "where .NET is installed, for .NET programs (default: the system's Program Files\\dotnet)",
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
    options::flag(
        &["dynamic"],
        "add what the code loads by name as it runs (LoadLibrary, dlopen), as far as it shows, \
         and the symbols it looks up",
    ),
    options::flag(
        &["follow-dynamic"],
        "the same, and what those libraries load in turn",
    ),
    options::flag(
        &["run"],
        "run the program (nothing else here does), and add what it loads as it runs: who asked, \
         what fails, and what only running it, or only its files, show. What follows -- is its \
         arguments. This system's programs only; it does whatever it does",
    )
    .running(),
    options::value(
        &["time-limit"],
        "<seconds>",
        "how long --run lets it run, before it and all it started are ended (default 30)",
    )
    .running(),
    options::flag(&["no-symbols"], "don't check imports against exports"),
    options::flag(
        &["csv"],
        "as CSV: each module once, with what its file says of it; with --imports, each import; \
         of a comparison, each difference",
    ),
    options::JSON,
    options::output(
        &["save"],
        "write the graph to a file, to open on another machine, or compare with",
    ),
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
    let (sysroot, api_sets) = (args.path("sysroot"), args.path("apiset-schema"));
    let (program, dotnet) = (args.path("program"), args.path("dotnet-root"));
    let cpu = args.value("cpu");
    if let Some(level) = cpu.filter(|c| !turbonop_deps::is_processor_level(c)) {
        return Err(options::misused(format!(
            "--cpu {level}: not a processor level ({})",
            turbonop_deps::processor_levels()
                .collect::<Vec<_>>()
                .join(", ")
        )));
    }
    let order = order(args)?;
    let environment = args.values("environment").map(|v| match v.split_once('=') {
        Some((name, value)) if turbonop_deps::is_environment(name) => {
            Ok((name.to_string(), value.to_string()))
        }
        _ => Err(options::misused(format!(
            "--environment {v}: not <name>=<value>, of {}",
            turbonop_deps::environment_names()
                .collect::<Vec<_>>()
                .join(", ")
        ))),
    });
    let environment = environment.collect::<Result<Vec<_>, _>>()?;
    let (save, save_order) = (args.path("save"), args.path("save-order"));
    let csv = args.has("csv");
    let launching = launching(args)?;
    let base = match launching {
        Some(_) => None,
        None => args.one_base()?,
    };
    if base.is_some()
        && let Some(o) = ["exports", "save", "save-order"]
            .iter()
            .find(|o| args.has(o))
    {
        return Err(options::misused(format!(
            "--{o} is of one program, not of a comparison"
        )));
    }
    let request = Request {
        image: Path::new(args.one("image")?),
        sysroot: sysroot.as_deref(),
        program: program.as_deref(),
        directories: args.values("L").map(PathBuf::from).collect(),
        environment,
        cpu,
        api_sets: api_sets.as_deref(),
        dotnet: dotnet.as_deref(),
        symbols: !args.has("no-symbols"),
        system: args.has("system"),
        run_time: args.has("dynamic") || args.has("follow-dynamic"),
        follow_run_time: args.has("follow-dynamic"),
        facts: args.has("modules") || save.is_some() || (csv && !args.has("imports")),
        order,
        run: launching,
    };
    if let Some(l) = &request.run {
        crate::out::notes(&[format!(
            "running {}, for {} seconds at most",
            request.image.display(),
            l.limit.as_secs()
        )]);
    }
    if let Some(base) = &base {
        let before = Request {
            image: base,
            ..request.clone()
        };
        let found = deps::compare::compare(session, &request, &before)?;
        let differs = found.differs;
        let printed = if csv {
            crate::out::print(csv::comparison(&found).as_bytes())
        } else {
            crate::out::answer(args, found, compare::text)?
        };
        return Ok(if differs && printed == ExitCode::SUCCESS {
            ExitCode::from(options::NO)
        } else {
            printed
        });
    }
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
    let failed = |path: &Path, e: &dyn std::fmt::Display| {
        options::Failure::Failed(format!("{}: {e}", path.display()))
    };
    if let Some(path) = &save_order {
        let text = turbonop_deps::order::text_of(&found.graph.searched);
        std::fs::write(path, text).map_err(|e| failed(path, &e))?;
        crate::out::notes(&[format!("wrote the search order to {}", path.display())]);
    }
    if let Some(path) = &save {
        let file = std::fs::File::create(path).map_err(|e| failed(path, &e))?;
        deps::save(&found, std::io::BufWriter::new(file)).map_err(|e| failed(path, &e))?;
        crate::out::notes(&[format!("wrote the graph to {}", path.display())]);
    }
    let not_started = |r: &deps::run::Run| matches!(r.ended, deps::run::Ended::NotStarted(_));
    let loads = found.loads() && !found.run.as_ref().is_some_and(not_started);
    let printed = if csv {
        let text = if shown.imports {
            csv::imports(&found.graph)
        } else {
            csv::modules(&found.graph)
        };
        crate::out::print(text.as_bytes())
    } else {
        crate::out::answer(args, found, |found| as_text(found, &shown))?
    };
    if !loads && printed == ExitCode::SUCCESS {
        return Ok(ExitCode::from(options::NO));
    }
    Ok(printed)
}

/// How the program is to be run, if it is.
fn launching(args: &Arguments) -> Result<Option<deps::run::Launching>, options::Failure> {
    /// A day: as good as no limit, and no more than a clock can count.
    const MOST: u64 = 24 * 60 * 60;
    let limit: Option<u64> = args.number("time-limit")?;
    if !args.has("run") {
        return match limit {
            Some(_) => Err(options::misused("--time-limit is for --run")),
            None => Ok(None),
        };
    }
    if let Some(o) = ["exports", "csv", "sysroot"].iter().find(|o| args.has(o)) {
        return Err(options::misused(format!("--run or --{o}, not both")));
    }
    // (All of them after `--`: none is a base's, by --base.)
    if args.dashes.unwrap_or(args.base.len()) > 0 {
        return Err(options::misused("--run or --base, not both"));
    }
    match limit.unwrap_or(30) {
        seconds @ 1..=MOST => Ok(Some(deps::run::Launching {
            arguments: args.base.iter().map(Into::into).collect(),
            limit: std::time::Duration::from_secs(seconds),
        })),
        _ => Err(options::misused(format!(
            "--time-limit needs 1 to {MOST} seconds"
        ))),
    }
}

/// The largest file read for a search order.
const MAX_ORDER: u64 = 1 << 20;

/// The search order given: a file's, or the steps given one by one.
fn order(args: &Arguments) -> Result<Option<Order>, options::Failure> {
    use std::io::Read as _;
    let steps: Vec<&str> = args.values("search").collect();
    let wrong =
        |e: turbonop_deps::order::OrderError, of: &str| options::misused(format!("{of}: {e}"));
    let Some(path) = args.path("order") else {
        return match &steps[..] {
            [] => Ok(None),
            steps => Order::parse(&steps.join("\n"), Path::new(""))
                .map(Some)
                .map_err(|e| wrong(e, "--search")),
        };
    };
    if !steps.is_empty() {
        return Err(options::misused("--order or --search, not both"));
    }
    let failed =
        |e: &dyn std::fmt::Display| options::Failure::Failed(format!("{}: {e}", path.display()));
    let mut text = String::new();
    std::fs::File::open(&path)
        .and_then(|f| f.take(MAX_ORDER).read_to_string(&mut text))
        .map_err(|e| failed(&e))?;
    let order = Order::parse(&text, path.parent().unwrap_or(Path::new("")));
    order
        .map(Some)
        .map_err(|e| wrong(e, &path.display().to_string()))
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
        Status::WrongVersion {
            path,
            version,
            wanted,
        } => format!(
            "WRONG VERSION: {} is {version}, not {wanted}",
            display(path)
        ),
        Status::Unreadable { path, why } => format!("UNREADABLE: {}: {why}", display(path)),
        Status::ApiSet {
            host: None,
            known: true,
        } => "API set, NO HOST on this system".into(),
        Status::ApiSet { .. } => {
            "API set (no schema to resolve it: give --sysroot or --apiset-schema)".into()
        }
        Status::SharedCache => "(in the dyld shared cache)".into(),
        Status::Unsearched => "(a system library: not searched)".into(),
        Status::Host => "(the host's: its runtime, or JavaScript)".into(),
        Status::Framework { dir } => format!("{}  (.NET's framework)", display(dir)),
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
        DepKind::RunTime => "  [by name, as it runs]",
        DepKind::Framework => "  [framework]",
        DepKind::Runtime => "  [the runtime]",
        DepKind::Application => "  [its application]",
        DepKind::Reference => "  [.NET assembly]",
        DepKind::PlatformInvoke => "  [P/Invoke]",
        // (How most are loaded: unmarked.)
        DepKind::Import | DepKind::ApiSetHost | DepKind::Needed | DepKind::Dylib => "",
    }
}

/// Whether the graph is of PE images.
fn is_pe(g: &Graph) -> bool {
    g.modules.first().and_then(|m| m.format) == Some(turbonop_image::Format::Pe)
}

/// What the process gets and needs, a line each; with `all`, the modules
/// too.
fn process(g: &Graph, all: bool, out: &mut String) {
    let process = &g.process;
    if process.protections.is_empty() && process.requirements.is_empty() {
        return;
    }
    let ways = g.ways();
    let reasons = |list: &[turbonop_deps::process::Reason], out: &mut String| {
        for r in list.iter().filter(|_| all) {
            let way = ways.to(r.module);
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
        let _ = writeln!(out, "  {}: {} needed; {}", r.name, r.needs, r.why);
        reasons(&r.by, out);
    }
}

fn as_text(found: &Response, a: &Shown) -> String {
    let mut out = files_text(found, a);
    if let Some(run) = &found.run {
        run::text(&found.graph, run, &mut out);
    }
    out
}

/// What its files say.
fn files_text(found: &Response, a: &Shown) -> String {
    let g = &found.graph;
    let mut out = String::new();
    if a.protections {
        let _ = writeln!(out, "{}", found.conclusion());
        process(g, true, &mut out);
        return out;
    }
    if a.modules {
        let _ = writeln!(out, "{}", found.conclusion());
        problems(g, &mut out);
        modules(g, &mut out);
        return out;
    }
    if !a.problems {
        let _ = writeln!(out, "{}", found.conclusion());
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
        tree(g, a, &mut out);
        run_time::calls(g, &mut out);
    }
    if !a.problems && !g.problems.is_empty() {
        out.push('\n');
    }
    problems(g, &mut out);
    if a.problems && g.problems.is_empty() {
        let _ = writeln!(
            out,
            "No problems: everything it loads was found, with what it imports."
        );
    }
    if !a.problems {
        for cycle in g.cycles() {
            let names: Vec<&str> = cycle.iter().map(|&m| g.modules[m].name.as_str()).collect();
            let _ = writeln!(
                out,
                "note: these load each other, which is no error: {}",
                first_few(&names, 8)
            );
        }
    }
    for n in &g.notes {
        let _ = writeln!(out, "note: {n}");
    }
    out
}

/// What's wrong, if anything is; for what is missing, where it was looked
/// for.
fn problems(g: &Graph, out: &mut String) {
    if g.problems.is_empty() {
        return;
    }
    let _ = writeln!(out, "Problems:");
    for p in &g.problems {
        let level = match p.severity {
            Severity::Error => "error",
            Severity::Warning => "warning",
        };
        let _ = write!(out, "  {level}: {}", p.message);
        if !p.symbols.is_empty() {
            let _ = write!(out, ": {}", first_few(&p.symbols, 8));
        }
        out.push('\n');
        if let Status::Missing { tried } | Status::ApiSetHostMissing { tried, .. } =
            &g.modules[p.module].status
            && !tried.is_empty()
        {
            let _ = writeln!(out, "    looked in: {}", list_dirs(tried, is_pe(g)));
        }
    }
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
            Built::At(t) => format!(
                "linked {} UTC",
                turbonop_core::text::date_time(u64::from(t))
            ),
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
    let mut dirs: Vec<String> = Vec::new();
    for t in tried {
        let d = t.parent().map(|d| shown(d, pe)).unwrap_or_default();
        if !dirs.contains(&d) {
            dirs.push(d);
        }
    }
    first_few(&dirs, 6)
}

/// A list's first items, `shown` of them, and how many more there are.
fn first_few<S: AsRef<str>>(items: &[S], shown: usize) -> String {
    let first: Vec<&str> = items.iter().take(shown).map(AsRef::as_ref).collect();
    let mut s = first.join(", ");
    if let more @ 1.. = items.len().saturating_sub(shown) {
        s.push_str(&format!(", and {more} more (--json lists all)"));
    }
    s
}

/// A line of the tree: a module's dependency, or those on the API sets of
/// one host.
struct Row<'g> {
    /// The module it is under, and how deep.
    under: usize,
    depth: usize,
    name: std::borrow::Cow<'g, str>,
    module: usize,
    kind: DepKind,
    /// The dependency, whose imports are listed. (None: several's.)
    dep: Option<&'g turbonop_deps::Dep>,
    /// Whether it is only what may be loaded by name.
    possible: bool,
}

/// The image's dependencies, and theirs: each module's own once (later,
/// "above"), API sets of one host together.
fn tree(g: &Graph, a: &Shown, out: &mut String) {
    let mut shown = vec![None; g.modules.len()];
    shown[0] = Some(0);
    // (The rows to come, the next last: no recursion, however deep.)
    let mut next = rows(g, a, 0, 1);
    while let Some(row) = next.pop() {
        let pad = "  ".repeat(row.depth);
        line(g, &pad, &row, &shown, out);
        if let Some(d) = row.dep {
            imports(a, &pad, d, out);
        }
        if shown[row.module].is_none() {
            shown[row.module] = Some(row.under);
            next.extend(rows(g, a, row.module, row.depth + 1));
        }
    }
}

/// Module `m`'s rows, at `depth`, the last first.
fn rows<'g>(g: &'g Graph, a: &Shown, m: usize, depth: usize) -> Vec<Row<'g>> {
    if depth > a.depth {
        return Vec::new();
    }
    let mut out = Vec::new();
    let mut hosts: std::collections::HashMap<usize, usize> = std::collections::HashMap::new();
    let mut grouped: Vec<(usize, Vec<&str>)> = Vec::new();
    for (i, d) in g.modules[m].deps.iter().enumerate() {
        let t = &g.modules[d.module];
        // An API set whose host was found: with the others of that host.
        let api_set =
            turbonop_pe_image::apiset::is_api_set_name(&d.name) && t.status.path().is_some();
        if api_set && !a.apisets && d.kind != DepKind::RunTime {
            let at = *hosts.entry(d.module).or_insert(grouped.len());
            match grouped.get_mut(at) {
                Some((_, names)) => names.push(&d.name),
                None => grouped.push((d.module, vec![&d.name])),
            }
            continue;
        }
        let last = d.name.rsplit(['/', '\\']).next().unwrap_or(&d.name);
        let name = if d.kind == DepKind::Reference {
            // (By its assembly's name and version, never its file's.)
            d.name.as_str().into()
        } else if last.eq_ignore_ascii_case(&t.name) || t.status.path().is_none() {
            d.name.as_str().into()
        } else {
            format!("{} -> {}", d.name, t.name).into()
        };
        out.push(Row {
            under: m,
            depth,
            name,
            module: d.module,
            kind: d.kind,
            dep: Some(d),
            possible: g.modules[m].run_time.as_ref().and_then(|r| r.known(i))
                == Some(Known::Possible),
        });
    }
    out.extend(grouped.into_iter().map(|(host, names)| {
        let label = if names.len() == 1 {
            format!("{} -> {}", names[0], g.modules[host].name)
        } else {
            format!("{} API sets -> {}", names.len(), g.modules[host].name)
        };
        Row {
            under: m,
            depth,
            name: label.into(),
            module: host,
            kind: DepKind::Import,
            dep: None,
            possible: false,
        }
    }));
    out.reverse();
    out
}

fn line(g: &Graph, pad: &str, row: &Row<'_>, shown: &[Option<usize>], out: &mut String) {
    let (name, target) = (&row.name, row.module);
    let t = &g.modules[target];
    let place = match shown[target] {
        // (Where its own are.)
        Some(0) if t.status.path().is_some() => "(above)".to_string(),
        Some(under) if t.status.path().is_some() => {
            format!("(above, under {})", g.modules[under].name)
        }
        _ => where_is(&t.status, is_pe(g)),
    };
    let tag = if row.possible {
        "  [possibly, by name as it runs]"
    } else {
        tag(row.kind)
    };
    // (A package's, for each kind of processor.)
    let mut others = String::new();
    let is_bytecode =
        |m: &turbonop_deps::Module| matches!(m.format, Some(turbonop_image::Format::Bytecode(_)));
    if g.modules.first().is_some_and(is_bytecode) && !t.by_processor.is_empty() {
        let abis: Vec<&str> = t.by_processor.iter().map(|(abi, _)| abi.as_str()).collect();
        others = format!("; and for {}", abis.join(", "));
    }
    let _ = writeln!(out, "{pad}{name}  {place}{others}{tag}");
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

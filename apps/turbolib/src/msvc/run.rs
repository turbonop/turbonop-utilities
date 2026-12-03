//! Running the `lib` personality: from the command line to what is printed,
//! written, and returned.
//!
//! `lib.exe` prints everything, diagnostics included, on standard output
//! (measured); `llvm-lib` prints diagnostics on standard error. Under
//! `lib.exe`'s flavor, turbolib prints its own one-line banner where
//! `lib.exe` prints Microsoft's, unless `/NOLOGO` is given.

use super::args::{self, Flavor};
use super::diag::{Diag, Kind, Reporter};
use super::inputs::{self, InputKind, MachineCheck};
use super::library;
use super::options::{self, Options};
use super::order::{self, Input};
use crate::output;
use crate::settings::{Fold, Inject, Locals, Pick, Precomp, Pull, Settings, Verify};
use std::borrow::Cow;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use turbonop_archive::Fields;
use turbonop_archive::coff::{
    Layout, MemberHeader, MemberSymbol, MemberSymbols, SizeLimit, Style, WriteError,
};
use turbonop_coff::Machine;
use turbonop_fold::coff::rewrite;

/// The environment a run sees.
#[derive(Clone, Debug, Default)]
pub struct Env {
    /// `_LIB_`: more options, read after the command line (`lib.exe` only).
    pub lib_options: Option<String>,
    /// `LIB`: directories searched for inputs, separated by `;`.
    pub lib_path: Option<String>,
    /// `TURBOLIB_OPTIONS`: turbolib's own options, read before
    /// `/TURBOLIB:`'s.
    pub turbolib_options: Option<String>,
    /// The current directory, against which relative paths are read.
    pub cwd: PathBuf,
    /// Whether the process ends when the run does: what a run leaves
    /// (the inputs' mappings, folding's results) is then let go by the
    /// process's end rather than freed one by one.
    pub ends_after: bool,
}

impl Env {
    /// The process's environment.
    pub fn from_process() -> Env {
        Env {
            lib_options: std::env::var("_LIB_").ok(),
            lib_path: std::env::var("LIB").ok(),
            turbolib_options: std::env::var("TURBOLIB_OPTIONS").ok(),
            cwd: std::env::current_dir().unwrap_or_default(),
            ends_after: true,
        }
    }
}

/// turbolib's options: `TURBOLIB_OPTIONS`, then each `/TURBOLIB:`. A bad one
/// is fatal, worded as `lib.exe` words a bad option (LNK1117).
fn settings(flavor: Flavor, opts: &Options, env: &Env) -> Result<Settings, Diag> {
    let fail = |text: String| match flavor {
        Flavor::Lib => Diag::fatal(1117, text),
        Flavor::LlvmLib => Diag::llvm(Kind::Fatal, text),
    };
    let mut s = Settings::default();
    if let Some(text) = &env.turbolib_options {
        s.apply_env(text)
            .map_err(|e| fail(format!("TURBOLIB_OPTIONS: {e}")))?;
    }
    for o in &opts.turbolib {
        s.apply(o)
            .map_err(|e| fail(format!("syntax error in option 'TURBOLIB:{o}' ({e})")))?;
    }
    s.finish(crate::settings::Format::Coff)
        .map_err(|e| fail(format!("turbolib: {e}")))?;
    Ok(s)
}

/// What a run printed and returned.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Outcome {
    pub stdout: String,
    pub stderr: String,
    pub exit: i32,
}

/// The banner printed without `/NOLOGO`, followed by a blank line as
/// `lib.exe`'s is.
pub fn banner() -> String {
    format!(
        "turbolib {} (TurboNOP), a library manager compatible with lib.exe\n\n",
        env!("CARGO_PKG_VERSION")
    )
}

struct Out {
    flavor: Flavor,
    stdout: String,
    stderr: String,
}

impl Out {
    /// A diagnostic, on the stream the tool uses for them.
    fn diag(&mut self, s: &str) {
        let to = match self.flavor {
            Flavor::Lib => &mut self.stdout,
            Flavor::LlvmLib => &mut self.stderr,
        };
        to.push_str(s);
        to.push('\n');
    }
}

/// Runs the personality on `args` (the words after the program's name).
pub fn run(flavor: Flavor, args: &[String], env: &Env) -> Outcome {
    let mut out = Out {
        flavor,
        stdout: String::new(),
        stderr: String::new(),
    };
    let exit = run_inner(flavor, args, env, &mut out);
    Outcome {
        stdout: out.stdout,
        stderr: out.stderr,
        exit,
    }
}

fn run_inner(flavor: Flavor, args: &[String], env: &Env, out: &mut Out) -> i32 {
    let mut read = |p: &str| std::fs::read(resolve(&env.cwd, p));
    let lib_env = match flavor {
        Flavor::Lib => env.lib_options.as_deref(),
        Flavor::LlvmLib => None,
    };
    let words = match args::expand(flavor, args, lib_env, &mut read) {
        Ok(w) => w,
        Err(e) => {
            // lib.exe reads response files before /NOLOGO takes effect, so
            // its banner comes first (measured).
            let d = match flavor {
                Flavor::Lib => {
                    out.stdout.push_str(&banner());
                    Diag::fatal(1104, format!("cannot open file '{}'", e.path))
                }
                Flavor::LlvmLib => Diag::llvm(Kind::Fatal, e.error.to_string()),
            };
            out.diag(&d.render(flavor));
            return exit_of(flavor, &d);
        }
    };
    let (opts, parse_diags) = match options::parse(flavor, &words) {
        Ok(p) => p,
        Err(d) => {
            // So are /WX: and /IGNORE: numbers.
            if flavor == Flavor::Lib && d.code == 1147 {
                out.stdout.push_str(&banner());
            }
            out.diag(&d.render(flavor));
            return exit_of(flavor, &d);
        }
    };
    if flavor == Flavor::Lib && !opts.nologo {
        out.stdout.push_str(&banner());
    }
    if opts.help {
        out.stdout.push_str(&help(flavor));
        out.stdout.push('\n');
        return 0;
    }
    let mut r = Reporter::new(flavor, opts.warnings.clone());
    for d in parse_diags {
        if r.report(d).is_err() {
            return finish(out, r);
        }
    }
    let settings = match settings(flavor, &opts, env) {
        Ok(s) => s,
        Err(d) => {
            let _ = r.report(d);
            return finish(out, r);
        }
    };
    if let Some(n) = settings.threads {
        turbonop_par::set_threads(n);
    }
    let _ = run_mode(flavor, &opts, &settings, env, out, &mut r);
    finish(out, r)
}

fn exit_of(flavor: Flavor, d: &Diag) -> i32 {
    match flavor {
        Flavor::Lib => d.code as i32,
        Flavor::LlvmLib => 1,
    }
}

fn finish(out: &mut Out, r: Reporter) -> i32 {
    for l in &r.lines {
        out.diag(l);
    }
    r.exit
}

/// `p` against the current directory.
pub(super) fn resolve(cwd: &Path, p: &str) -> PathBuf {
    let path = Path::new(p);
    if path.is_absolute() {
        path.to_path_buf()
    } else {
        cwd.join(path)
    }
}

/// Where an input is found: as given, then in each `/LIBPATH` directory,
/// then in each of `LIB`'s.
fn find_input(opts: &Options, env: &Env, name: &str) -> Option<PathBuf> {
    let direct = resolve(&env.cwd, name);
    if direct.is_file() {
        return Some(direct);
    }
    if Path::new(name).is_absolute() {
        return None;
    }
    let lib_dirs = env
        .lib_path
        .as_deref()
        .unwrap_or("")
        .split(';')
        .filter(|d| !d.is_empty())
        .map(str::to_string);
    opts.libpath
        .iter()
        .cloned()
        .chain(lib_dirs)
        .map(|d| resolve(&env.cwd, &d).join(name))
        .find(|p| p.is_file())
}

/// An input read into memory.
pub(super) struct Read {
    pub(super) name: String,
    pub(super) path: PathBuf,
    pub(super) data: turbonop_mmap::Mmap,
}

pub(super) fn read_input(
    opts: &Options,
    env: &Env,
    name: &str,
    flavor: Flavor,
) -> Result<Read, Diag> {
    let missing = || match flavor {
        Flavor::Lib => Diag::fatal(1181, format!("cannot open input file '{name}'")),
        Flavor::LlvmLib => Diag::llvm(Kind::Fatal, "no such file or directory").on(name),
    };
    let path = find_input(opts, env, name).ok_or_else(missing)?;
    let data = turbonop_mmap::Mmap::open(&path).map_err(|_| missing())?;
    Ok(Read {
        name: name.to_string(),
        path,
        data,
    })
}

/// A member's name as text (names are bytes; lib.exe writes them in the
/// code page it runs under, and llvm-lib in UTF-8).
fn text(name: &[u8]) -> String {
    String::from_utf8_lossy(name).into_owned()
}

fn run_mode(
    flavor: Flavor,
    opts: &Options,
    settings: &Settings,
    env: &Env,
    out: &mut Out,
    r: &mut Reporter,
) -> Result<(), ()> {
    if opts.def.is_some() {
        return super::def::run(flavor, opts, env, r);
    }
    if let Some(list_to) = &opts.list {
        return list(flavor, opts, env, out, r, list_to.as_deref());
    }
    if !opts.extract.is_empty() {
        return extract(flavor, opts, env, r);
    }
    build(flavor, opts, settings, env, r)
}

/// `/LIST`: the first input that is a library, its members in reverse
/// archive order, on standard output or in the named file. Other inputs
/// are ignored, and nothing is written (measured, as `llvm-lib` also does).
fn list(
    flavor: Flavor,
    opts: &Options,
    env: &Env,
    out: &mut Out,
    r: &mut Reporter,
    to: Option<&str>,
) -> Result<(), ()> {
    for name in &opts.inputs {
        let input = match read_input(opts, env, name, flavor) {
            Ok(i) => i,
            Err(d) => return r.report(d),
        };
        let Ok(archive) = turbonop_archive::Archive::parse(&input.data) else {
            continue;
        };
        let mut names: Vec<String> = archive.files().map(|m| text(&m.name)).collect();
        names.reverse();
        let mut listing = String::new();
        for n in names {
            listing.push_str(&n);
            listing.push('\n');
        }
        match to {
            // lib.exe's diagnostics share standard output, so the listing
            // goes in order with them.
            None if flavor == Flavor::Lib => r.lines.extend(listing.lines().map(str::to_string)),
            None => out.stdout.push_str(&listing),
            Some(file) => {
                if std::fs::write(resolve(&env.cwd, file), listing).is_err() {
                    return r.report(Diag::fatal(1104, format!("cannot open file '{file}'")));
                }
            }
        }
        return Ok(());
    }
    Ok(())
}

/// `/EXTRACT:member`: the member, from the first input library, to `/OUT`
/// or (measured) to the member's file name in the current directory.
/// Members are matched as `lib.exe` matches names, without case; a member
/// not found is LNK4014.
fn extract(flavor: Flavor, opts: &Options, env: &Env, r: &mut Reporter) -> Result<(), ()> {
    let Some(name) = opts.inputs.first() else {
        return Ok(());
    };
    let input = match read_input(opts, env, name, flavor) {
        Ok(i) => i,
        Err(d) => return r.report(d),
    };
    let Ok(archive) = turbonop_archive::Archive::parse(&input.data) else {
        return r.report(Diag::fatal(1107, "invalid or corrupt file").on(input.name.clone()));
    };
    for want in &opts.extract {
        let key = order::key(want);
        let found = archive.files().find(|m| order::key(&text(&m.name)) == key);
        let Some(member) = found else {
            r.report(Diag::warning(
                4014,
                format!("cannot find member object {want}"),
            ))?;
            continue;
        };
        let to = match &opts.out {
            Some(o) => o.clone(),
            None => {
                let n = text(&member.name);
                n.rsplit(['\\', '/']).next().unwrap_or(&n).to_string()
            }
        };
        if write_file(&resolve(&env.cwd, &to), member.data).is_err() {
            return r.report(Diag::fatal(1104, format!("cannot open file '{to}'")));
        }
    }
    Ok(())
}

pub(super) fn write_file(path: &Path, data: &[u8]) -> io::Result<()> {
    let mut f = std::fs::File::create(path)?;
    f.write_all(data)
}

/// Making or updating a library.
fn build(
    flavor: Flavor,
    opts: &Options,
    settings: &Settings,
    env: &Env,
    r: &mut Reporter,
) -> Result<(), ()> {
    if opts.inputs.is_empty() && !opts.empty {
        // Measured: lib.exe writes nothing and says nothing. llvm-lib warns.
        if flavor == Flavor::LlvmLib && !opts.warnings.ignored.contains(&options::EMPTY_OUTPUT) {
            r.report(Diag::llvm(
                Kind::Warning,
                "warning: no input files, not writing output file\n         pass \
                 /llvmlibempty to write empty .lib file,\n         pass \
                 /ignore:emptyoutput to suppress warning",
            ))?;
        }
        return Ok(());
    }
    let mut clock = Clock::new();
    // Opened and mapped on many threads (a library of hundreds of objects
    // spends milliseconds in each open, the virus scanner's included); the
    // first input in order that can't be is the one reported.
    let mut read = Vec::with_capacity(opts.inputs.len());
    for opened in turbonop_par::map(&opts.inputs, 8, |name| read_input(opts, env, name, flavor)) {
        match opened {
            Ok(i) => read.push(i),
            Err(d) => return r.report(d),
        }
    }
    clock.lap("open");
    // Measured: lib.exe given one library and nothing else (no objects, no
    // /REMOVE) copies it, byte for byte, dates and tables as they were
    // (with /Brepro, /MACHINE, /NAME, /WX too), and says nothing. turbolib
    // does the same unless it is to fold. (Its own tables would differ
    // where the input's weren't made from its members, as ARM64X import
    // libraries' /<ECSYMBOLS>/ aren't.)
    // When folding, too, the library unfolded (nothing folded, or folding
    // failed) is that copy, and lib.exe's warnings (LNK4068, LNK4006),
    // which it doesn't give for a copy, aren't given.
    let folding =
        settings.fold != Fold::None || settings.precomp != Precomp::None || settings.report_odr;
    let lone = flavor == Flavor::Lib
        && read.len() == 1
        && opts.remove.is_empty()
        && turbonop_archive::Archive::parse(&read[0].data).is_ok_and(|a| !a.is_thin());
    if lone && !folding {
        return copy_lone(opts, env, read, r);
    }
    // The threads to run: with others' turbolib processes in mind (see
    // `slots`), unless a number was given.
    let mut slots = crate::slots::Slots::default();
    let total: u64 = read.iter().map(|i| i.data.len() as u64).sum();
    let sharing = settings.threads.is_none() && std::env::var_os("TURBONOP_THREADS").is_none();
    if sharing {
        crate::slots::share(&mut slots, total);
    }
    let mut check = MachineCheck::new(opts.machine.map(options::Machine::coff), flavor);
    let mut inputs = Vec::new();
    let mut kinds = Vec::new();
    for i in &read {
        let kind = match inputs::classify(flavor, &i.name, &i.data) {
            Ok(k) => k,
            Err(d) => return r.report(d),
        };
        kinds.push(kind);
        if kind != InputKind::Library {
            if flavor == Flavor::LlvmLib
                && let Err(d) = check.llvm(&i.name, kind)
            {
                return r.report(d);
            }
            inputs.push(Input::Object(i.name.clone()));
            continue;
        }
        let Ok(archive) = turbonop_archive::Archive::parse(&i.data) else {
            unreachable!("classified as a library")
        };
        let mut names = Vec::new();
        for m in archive.files() {
            let name = text(&m.name);
            if flavor == Flavor::LlvmLib {
                let checked =
                    inputs::classify(flavor, &name, m.data).and_then(|k| check.llvm(&name, k));
                if let Err(d) = checked {
                    return r.report(d);
                }
            }
            names.push(name);
        }
        inputs.push(Input::Library(i.name.clone(), names));
    }
    if flavor == Flavor::Lib {
        for (i, kind) in read.iter().zip(&kinds) {
            if *kind != InputKind::Library
                && let Err(d) = check.lib_object(&i.name, *kind)
            {
                return r.report(d);
            }
        }
    }
    clock.lap("classify");
    let mut ordered = match flavor {
        Flavor::Lib => match order::lib_order(&inputs, &opts.remove, opts.verbose) {
            Ok(o) => o,
            Err(d) => return r.report(d),
        },
        Flavor::LlvmLib => order::llvm_order(&inputs),
    };
    if flavor == Flavor::Lib {
        // Library members' machines: see `members_for_machine`.
        let archives: Vec<Option<turbonop_archive::Archive<'_>>> = read
            .iter()
            .zip(&kinds)
            .map(|(i, k)| {
                (*k == InputKind::Library)
                    .then(|| turbonop_archive::Archive::parse(&i.data).ok())
                    .flatten()
            })
            .collect();
        let files: Vec<Vec<turbonop_archive::Member<'_>>> = archives
            .iter()
            .map(|a| a.map(|a| a.files().collect()).unwrap_or_default())
            .collect();
        let machine_of = |source: order::Source| match source {
            order::Source::Member(i, m) => inputs::classify(flavor, "", files[i][m].data)
                .ok()
                .and_then(InputKind::machine),
            order::Source::Object(_) => None,
        };
        let from_objects = check.machine.is_some();
        if !from_objects {
            check.machine = ordered.members.iter().find_map(|&s| machine_of(s));
        }
        if check.machine.is_none() && !lone {
            r.report(Diag::warning(
                4068,
                "/MACHINE not specified; defaulting to X64",
            ))?;
        }
        // (A lone library is lib.exe's copy, every member kept: folding it
        // must keep them too.)
        if let Some(target) = check.machine.filter(|_| !lone) {
            let explicit = opts.machine.is_some() || from_objects;
            let mut kept = Vec::with_capacity(ordered.members.len());
            for &s in &ordered.members {
                match members_for_machine(target, explicit, machine_of(s)) {
                    Ok(true) => kept.push(s),
                    Ok(false) => {}
                    Err(d) => {
                        let order::Source::Member(i, m) = s else {
                            unreachable!("objects are checked apart")
                        };
                        let place = format!(
                            "{}({})",
                            shown_file(flavor, &read[i].name),
                            text(&files[i][m].name)
                        );
                        return r.report(d.on(place));
                    }
                }
            }
            ordered.members = kept;
        }
    }
    r.lines.extend(ordered.messages.iter().cloned());
    for w in ordered.warnings {
        r.report(w)?;
    }
    if opts.thin {
        return r.report(Diag::llvm(
            Kind::Fatal,
            "turbolib can't write thin libraries (/llvmlibthin) yet",
        ));
    }

    // Each member's name, header fields, bytes, and name in messages.
    let style = match flavor {
        Flavor::Lib if opts.brepro => Style::LibExeBrepro,
        Flavor::Lib => Style::LibExe { time: now() },
        Flavor::LlvmLib => Style::LlvmLib,
    };
    let archives: Vec<Option<turbonop_archive::Archive<'_>>> = read
        .iter()
        .zip(&kinds)
        .map(|(i, k)| {
            (*k == InputKind::Library)
                .then(|| turbonop_archive::Archive::parse(&i.data).ok())
                .flatten()
        })
        .collect();
    let members_of: Vec<Vec<turbonop_archive::Member<'_>>> = archives
        .iter()
        .map(|a| a.map(|a| a.files().collect()).unwrap_or_default())
        .collect();
    let mut members: Vec<Placed<'_>> = Vec::with_capacity(ordered.members.len());
    for &source in &ordered.members {
        members.push(match source {
            order::Source::Object(i) => {
                let input = &read[i];
                let name = match flavor {
                    Flavor::Lib => order::lib_member_name(&input.name),
                    Flavor::LlvmLib => input.name.clone(),
                };
                let (mtime, read_only) = file_time(&input.path);
                Placed {
                    name: name.into_bytes(),
                    fields: style.object_fields(mtime, read_only),
                    data: &input.data,
                    place: shown_file(flavor, &input.name),
                }
            }
            order::Source::Member(i, m) => {
                let member = &members_of[i][m];
                let fields = match style {
                    Style::LibExe { .. } => Fields::of(member),
                    Style::LibExeBrepro => Fields::new(b"-1", b"", b"", trim(member.mode)),
                    Style::LlvmLib => None,
                }
                .unwrap_or_else(|| style.object_fields(0, false));
                Placed {
                    name: member.name.to_vec(),
                    fields,
                    data: member.data,
                    place: format!(
                        "{}({})",
                        shown_file(flavor, &read[i].name),
                        text(&member.name)
                    ),
                }
            }
        });
    }

    // lib.exe's warnings about names defined twice: folding moves no
    // strong definition, so they are the unfolded library's.
    let duplicates = if flavor == Flavor::Lib && !lone {
        // (Import objects' names too, outside ARM64EC and ARM64X archives;
        // in those, lib.exe warns about some of an import's names and not
        // others, which isn't modeled.)
        let ec_archive = matches!(
            opts.machine.map(options::Machine::coff),
            Some(turbonop_coff::Machine::ARM64EC | turbonop_coff::Machine::ARM64X)
        );
        let imports: Vec<Vec<Vec<u8>>> = members
            .iter()
            .map(|m| {
                if ec_archive {
                    Vec::new()
                } else {
                    library::import_definitions(m.data)
                }
            })
            .collect();
        let strong: Vec<Vec<&[u8]>> = turbonop_par::map_costed(
            members.len(),
            |i| members[i].data.len() as u64,
            |i| library::strong_definitions(members[i].data, None),
        )
        .into_iter()
        .zip(&imports)
        .map(|(mut s, i)| {
            s.extend(i.iter().map(Vec::as_slice));
            s
        })
        .collect();
        let places: Vec<String> = members.iter().map(|m| m.place.clone()).collect();
        library::duplicate_warnings(&strong, &places)
    } else {
        Vec::new()
    };

    // Folding: the members rewritten, then the synthesized ones. Anything
    // that goes wrong in it is caught, and the library is then written
    // unfolded (see `guard`).
    clock.lap("order");
    // The PCH objects outside the library (pch=), mapped: of each, only
    // what the members' PCH users name is read.
    let mut pch_maps: Vec<(String, turbonop_mmap::Mmap)> = Vec::new();
    if folding {
        for p in &settings.pch {
            match turbonop_mmap::Mmap::open(env.cwd.join(p)) {
                Ok(m) => pch_maps.push((p.clone(), m)),
                Err(e) if settings.strict => {
                    let text = format!("turbolib: pch={p}: can't be read: {e}");
                    return r.report(match flavor {
                        Flavor::Lib => Diag::fatal(1000, text),
                        Flavor::LlvmLib => Diag::llvm(Kind::Fatal, text),
                    });
                }
                Err(e) => r.lines.push(format!(
                    "turbolib: warning: pch={p} can't be read ({e}), so it isn't used"
                )),
            }
        }
    }
    let pch_files: Vec<turbonop_fold::PchFile<'_>> = pch_maps
        .iter()
        .map(|(p, m)| turbonop_fold::PchFile {
            path: p.as_bytes(),
            data: m,
        })
        .collect();
    let pch_datas: Vec<&[u8]> = pch_files.iter().map(|f| f.data).collect();
    // The previous library (previous: the output's own path, or one
    // given), read whole: the output written may replace it, and its
    // members are kept from these bytes. One that can't be read is folded
    // afresh (no previous library).
    let previous_path = settings
        .previous
        .as_ref()
        .filter(|_| folding)
        .map(|p| match p {
            crate::settings::Previous::Output => resolve(&env.cwd, &output_path(opts, &read)),
            crate::settings::Previous::Path(p) => env.cwd.join(p),
        });
    let previous: Option<Vec<u8>> = previous_path.as_ref().and_then(|p| std::fs::read(p).ok());
    let incremental = previous_path
        .as_ref()
        .map(|_| rewrite::previous::Incremental {
            previous: previous.as_deref(),
            fingerprint: fingerprint(settings),
            max_waste_percent: settings.previous_waste,
            max_changed_percent: settings.previous_changes,
            refold: settings.refold,
        });
    let mut fell_back: Option<String> = None;
    // What tells this library from another, for the names of the members
    // turbolib makes: its file name, which an edit of a member (or a
    // member added or removed) leaves as it was.
    let library_name = library_file_name(&output_path(opts, &read));
    let folded = if folding {
        match crate::guard::catch(|| {
            fold(&members, settings, &pch_files, &library_name, incremental)
        }) {
            Ok(f) => Some(f),
            Err(why) => {
                fell_back = Some(why);
                None
            }
        }
    } else {
        None
    };
    // Folding that changed nothing (a library of import objects, or of
    // objects sharing nothing): the unfolded library is the same bytes,
    // and is written without a check.
    let unchanged = folded.as_ref().is_some_and(|f| {
        f.members.len() == members.len()
            && f.members.iter().zip(&members).all(|(o, m)| {
                !o.synthesized && o.holes.is_empty() && *o.name == *m.name && *o.data == *m.data
            })
    });
    if let Some(folded) = &folded {
        if settings.stats {
            r.lines.extend(stats_lines(&folded.report, &members));
            // What folding's members hold in memory (their bytes but
            // the holes, which are the inputs').
            let held = |synthesized: bool| {
                let (mut bytes, mut holes) = (0, 0);
                for m in folded
                    .members
                    .iter()
                    .filter(|m| m.synthesized == synthesized)
                {
                    if let Cow::Owned(d) = &m.data {
                        bytes += d.len();
                        holes += m.holes.len();
                    }
                }
                format!("{:.1} MiB ({holes} holes)", bytes as f64 / 1_048_576.0)
            };
            r.lines.push(format!(
                "turbolib: held: rewritten members {}, synthesized {}",
                held(false),
                held(true)
            ));
        }
        if settings.report_odr {
            r.lines.extend(odr_lines(&folded.report));
        }
        if settings.diagnose {
            r.lines
                .extend(diagnose_lines(&folded.report, &members, !settings.stats));
        }
    }
    for w in duplicates {
        r.report(w)?;
    }
    clock.lap("fold");
    // (lib.exe writes `/<ECSYMBOLS>/` only for `/MACHINE:ARM64EC` or
    // `ARM64X`: a machine it infers from a library's ARM64EC member gives
    // none, measured.)
    // (And a lone library folded that has one: lib.exe's library is its
    // copy, `/<ECSYMBOLS>/` and all.)
    let ec = match flavor {
        Flavor::Lib => {
            matches!(
                opts.machine.map(options::Machine::coff),
                Some(turbonop_coff::Machine::ARM64EC | turbonop_coff::Machine::ARM64X)
            ) || (lone
                && turbonop_archive::Archive::parse(&read[0].data)
                    .is_ok_and(|a| a.ec_symbols().is_some()))
        }
        Flavor::LlvmLib => matches!(
            check.machine,
            Some(turbonop_coff::Machine::ARM64EC | turbonop_coff::Machine::ARM64X)
        ),
    };
    let unfolded: Vec<Final<'_>> = members
        .iter()
        .map(|m| Final {
            name: &m.name,
            fields: m.fields,
            data: m.data,
            holes: &[],
            symbol_table: None,
            place: Cow::Borrowed(&m.place),
            index_only: None,
            index_defined: &[],
        })
        .collect();
    let out = output_path(opts, &read);
    let path = resolve(&env.cwd, &out);
    // The inputs' files, for the writer to read members from (rather than
    // faulting their mappings in).
    let mut maps: Vec<(&[u8], &std::fs::File)> = read
        .iter()
        .filter_map(|i| i.data.file().map(|f| (&i.data[..], f)))
        .collect();
    output::Sources::sort(&mut maps);
    let sources = output::Sources::new(&maps);
    // lib.exe's words, then the system's reason on a line of its own.
    let cannot = |r: &mut Reporter, out: &str, e: &io::Error| {
        let d = match flavor {
            Flavor::Lib => Diag::fatal(1104, format!("cannot open file '{out}'")),
            Flavor::LlvmLib => Diag::llvm(Kind::Fatal, "cannot write the output").on(out),
        };
        let result = r.report(d);
        r.lines.push(format!("turbolib: {out}: {e}"));
        result
    };

    if sharing {
        // Slots others let go of since.
        crate::slots::share(&mut slots, total);
    }

    // The folded library, written beside the output and checked; or why
    // it can't be used.
    let mut temp: Option<output::Temp> = None;
    // The unfolded library's layout, when the size guard found the folded
    // one no smaller.
    let mut not_smaller: Option<Layout<'_>> = None;
    if let Some(folded) = folded.as_ref().filter(|_| !unchanged) {
        let finals = folded_finals(folded, &members, style);
        let write_output = r.write_output;
        let checked = std::cell::Cell::new(None);
        let sizes = std::cell::Cell::new(None);
        // Not for a library folded from the previous one (`previous`): it is
        // that library with the changed members written unfolded, and an
        // image the previous one went into relinks against it; lib.exe's
        // library in its place would take every member turbolib made out
        // of it at once (the LLVM replay's run 3, step 230, where the
        // unfolded members had given back 95% of the saving; the next fold
        // then started afresh, with no state, and the relink was full).
        let reused = folded
            .report
            .incremental
            .as_ref()
            .is_some_and(|i| i.fresh.is_none());
        let guard = settings.size_guard(crate::settings::Format::Coff) && !reused;
        let attempt = crate::guard::catch(|| -> Result<Option<output::Temp>, Attempt<'_>> {
            if settings.inject == Some(Inject::Layout) {
                return Err(Attempt::Unusable("injected layout failure".into()));
            }
            // The folded library's layout; and the unfolded one's, for the
            // size guard and the self-check (its members' symbols read
            // again only where folding changed them).
            let symbols = member_symbol_lists(flavor, ec, &finals).map_err(|d| {
                Attempt::Unusable(format!("the folded library can't be laid out: {}", d.text))
            })?;
            let original_symbols = (guard || settings.verify != Verify::Off)
                .then(|| unfolded_symbols(flavor, ec, folded, &finals, &symbols, &unfolded));
            // The two layouts at once (each sorts its index on the threads
            // the other leaves).
            let (originals, layout) = turbonop_par::join(
                || {
                    original_symbols
                        .map(|s| s.map(|s| original_of(flavor, style, ec, &unfolded, s)))
                },
                || layout_of(flavor, style, ec, &finals, symbols),
            );
            let layout = layout.map_err(|d| {
                Attempt::Unusable(format!("the folded library can't be laid out: {}", d.text))
            })?;
            // (An unfolded library too large for its format can't be written:
            // the folded one is, whatever the guard says.)
            // (A lone library's unfolded library is its copy, lib.exe's.)
            let fallback = |o: &Layout<'_>| {
                if lone {
                    read[0].data.len() as u64
                } else {
                    o.size()
                }
            };
            match &originals {
                Some(Ok(Original::LaidOut(o))) => {
                    sizes.set(Some((layout.size(), fallback(o), true)));
                }
                Some(Ok(Original::TooLarge { size, .. })) => {
                    sizes.set(Some((layout.size(), *size, false)));
                }
                _ => {}
            }
            if guard
                && matches!(&originals, Some(Ok(Original::LaidOut(o))) if layout.size() >= fallback(o))
            {
                let Some(Ok(Original::LaidOut(o))) = originals else {
                    unreachable!("matched above")
                };
                return Err(Attempt::NotSmaller(o));
            }
            if !write_output {
                return Ok(None);
            }
            let datas: Vec<output::Bytes<'_>> = finals.iter().map(Final::bytes).collect();
            // The self-check's original (the unfolded library, laid out and
            // read, or read member by member when it is too large to lay
            // out) on the other cores while the folded library is written.
            let start = std::time::Instant::now();
            let original = (settings.verify != Verify::Off)
                .then(|| originals.expect("made for the self-check"))
                .transpose()
                .map_err(|d| {
                    Attempt::Unusable(format!(
                        "the unfolded library can't be laid out: {}",
                        d.text
                    ))
                })?
                .map(|o| match o {
                    Original::TooLarge { error: Some(d), .. } => Err(Attempt::Unusable(format!(
                        "the unfolded library can't be laid out: {}",
                        d.text
                    ))),
                    o => Ok(o),
                })
                .transpose()?;
            let options = verify_options(settings);
            let (written, read) = turbonop_par::join(
                || {
                    output::write_beside(
                        &path,
                        &layout,
                        &datas,
                        style.conventions().padding,
                        sources,
                    )
                },
                || {
                    original.as_ref().map(|o| {
                        let read = match o {
                            Original::LaidOut(l) => {
                                let members: Vec<turbonop_verify::coff::library::LaidOut<'_>> =
                                    unfolded
                                        .iter()
                                        .enumerate()
                                        .map(|(i, m)| (Cow::Borrowed(m.name), l.offset(i), m.data))
                                        .collect();
                                turbonop_verify::coff::library::read_laid_out(
                                    l.head(),
                                    members,
                                    &options,
                                )
                            }
                            Original::TooLarge { index, .. } => {
                                let members = unfolded
                                    .iter()
                                    .map(|m| (Cow::Borrowed(m.name), m.data))
                                    .collect();
                                let entries = index
                                    .symbols
                                    .iter()
                                    .map(|s| (&*s.name, s.member as usize))
                                    .collect();
                                Ok(turbonop_verify::coff::library::read_unlaid(
                                    members,
                                    entries,
                                    index.ec_symbols.is_some(),
                                    &options,
                                ))
                            }
                        };
                        (read, start.elapsed())
                    })
                },
            );
            let written = written.map_err(Attempt::Io)?;
            if let Some((read, originals)) = read {
                let read = read.map_err(Attempt::Unusable)?;
                let times = self_check(&read, &written, &options, settings, &pch_datas)
                    .map_err(Attempt::Unusable)?;
                checked.set(Some((start.elapsed(), originals, times)));
            }
            Ok(Some(written))
        });
        match attempt {
            Ok(Ok(t)) => temp = t,
            // The disk, not folding: the unfolded library would fail the
            // same way.
            Ok(Err(Attempt::Io(e))) => return cannot(r, &out, &e),
            Ok(Err(Attempt::Unusable(why))) | Err(why) => fell_back = Some(why),
            // Not a failure: lib.exe's library, which folding didn't make
            // smaller, with nothing printed (but under stats).
            Ok(Err(Attempt::NotSmaller(layout))) => not_smaller = Some(layout),
        }
        if settings.stats
            && let Some((f, u, writable)) = sizes.get()
        {
            r.lines.push(if !writable {
                format!(
                    "turbolib: size: {f} bytes folded, {u} bytes unfolded (too large to write unfolded)"
                )
            } else if not_smaller.is_some() {
                format!(
                    "turbolib: size guard: the folded library ({f} bytes) wouldn't be smaller than the unfolded one ({u} bytes), so it was written unfolded"
                )
            } else {
                format!(
                    "turbolib: size: {f} bytes folded, {u} bytes unfolded ({} saved{})",
                    u as i64 - f as i64,
                    if guard { "" } else { "; size guard off" }
                )
            });
        }
        clock.lap("archive");
        if let (true, Some((all, originals, (rewritten, compared)))) =
            (settings.stats, checked.get())
        {
            r.lines.push(format!(
                "turbolib: self-check {:.3} s (in archive): original laid out and read {:.3} (as the folded library was written), written library read {:.3}, compared {:.3}",
                all.as_secs_f64(),
                originals.as_secs_f64(),
                rewritten.as_secs_f64(),
                compared.as_secs_f64(),
            ));
        }
    }
    if let Some(why) = &fell_back
        && settings.strict
    {
        let text = format!("turbolib: folding failed: {why}");
        return r.report(match flavor {
            Flavor::Lib => Diag::fatal(1000, text),
            Flavor::LlvmLib => Diag::llvm(Kind::Fatal, text),
        });
    }
    if lone && (folded.is_none() || fell_back.is_some() || unchanged || not_smaller.is_some()) {
        if let Some(why) = &fell_back {
            r.lines.push(format!(
                "turbolib: warning: folding {out} failed, so it was written unfolded: {why}"
            ));
        }
        drop(not_smaller);
        drop(unfolded);
        drop(folded);
        drop(members);
        drop(members_of);
        drop(archives);
        return copy_lone(opts, env, read, r);
    }
    // A library folded from the previous one that can't be used (the
    // self-check refused it, or it couldn't be laid out): folded afresh
    // instead, not written unfolded. Unfolded, it would hold none of the
    // members turbolib made, and link.exe's incremental relink of an image
    // they went into fails when they go away (LNK1236, LNK1107: see
    // docs/turbolib.md, "A member gone from a library fails the relink");
    // folded afresh, they keep their names (the precompiled-types member
    // too, empty if need be).
    if let Some(why) = &fell_back
        && settings.previous.is_some()
        && !settings.refold
    {
        r.lines.push(format!(
            "turbolib: warning: folding {out} from the previous library failed, so it was folded afresh: {why}"
        ));
        let mut again = settings.clone();
        again.refold = true;
        drop(not_smaller);
        drop(unfolded);
        drop(folded);
        drop(members);
        drop(members_of);
        drop(archives);
        return build(flavor, opts, &again, env, r);
    }
    if folded.is_none() || fell_back.is_some() || unchanged || not_smaller.is_some() {
        let laid_out = match not_smaller.take() {
            Some(l) => Ok(l),
            None => lay_out(flavor, style, ec, &unfolded),
        };
        let layout = match laid_out {
            Ok(l) => l,
            Err(d) => {
                // No fallback can be written (the unfolded library is too
                // large for its format): say why the folded one wasn't used.
                if let Some(why) = &fell_back {
                    r.lines.push(format!(
                        "turbolib: folding {out} failed, and unfolded it can't be written either: {why}"
                    ));
                }
                return r.report(d);
            }
        };
        if let Some(why) = &fell_back {
            r.lines.push(format!(
                "turbolib: warning: folding {out} failed, so it was written unfolded: {why}"
            ));
        }
        if !r.write_output {
            return Ok(());
        }
        let datas: Vec<output::Bytes<'_>> = unfolded.iter().map(Final::bytes).collect();
        match output::write_beside(&path, &layout, &datas, style.conventions().padding, sources) {
            Ok(t) => temp = Some(t),
            Err(e) => return cannot(r, &out, &e),
        }
        clock.lap("archive");
    }
    let Some(temp) = temp else {
        return Ok(());
    };
    // The inputs are mapped, and the output may be one of them (`lib
    // x.lib a.obj` updates x.lib): then they are let go before the new
    // file takes its place. Otherwise, in a process that ends now, the new
    // file takes its place first, and what is left goes with the process
    // (unmapping and freeing it one by one took 0.2 s for clangSema.lib).
    // An output that is a mapped input can't be replaced (Windows refuses,
    // at once), so one try says which it is.
    let mut temp = Some(temp);
    if env.ends_after
        && let Some(t) = temp.take()
        && let Err(t) = t.replace_once(&path)
    {
        temp = Some(t);
    }
    match temp {
        None => {
            std::mem::forget(unfolded);
            std::mem::forget(folded);
            std::mem::forget(members);
            std::mem::forget(members_of);
            std::mem::forget(archives);
            std::mem::forget(read);
        }
        Some(temp) => {
            drop(unfolded);
            drop(folded);
            drop(members);
            drop(members_of);
            drop(archives);
            drop(read);
            if let Err(e) = temp.replace(&path) {
                return cannot(r, &out, &e);
            }
        }
    }
    clock.lap("write");
    if settings.stats {
        r.lines.push(clock.report());
    }
    Ok(())
}

/// Whether `lib.exe` keeps a library's member of `machine` in a library for
/// `target` (`explicit`: given by `/MACHINE` or an object, rather than
/// inferred from the first member), or the error it stops with. lib.exe
/// doesn't check library members against the machine as it checks
/// objects, but measured with 14.52 on import libraries `lib /DEF` made:
///
/// - for ARM64, it leaves out ARM64EC and x64 members, without a word (so
///   an ARM64X library archived again without `/MACHINE` loses its EC
///   half, its first member being ARM64);
/// - for an ARM64EC machine inferred from the first member, x64 members;
/// - for x64, an ARM64 or ARM64EC member is LNK1392;
/// - x86 and x64 members together are kept, and so is everything for
///   ARM64X, and for ARM64EC given by `/MACHINE`.
fn members_for_machine(
    target: Machine,
    explicit: bool,
    machine: Option<Machine>,
) -> Result<bool, Diag> {
    let Some(m) = machine else {
        return Ok(true);
    };
    Ok(match target {
        Machine::ARM64 => !matches!(m, Machine::ARM64EC | Machine::AMD64),
        Machine::ARM64EC if !explicit => m != Machine::AMD64,
        Machine::AMD64 if matches!(m, Machine::ARM64 | Machine::ARM64EC) => {
            return Err(Diag::fatal(
                1392,
                "Incompatible object type found. Did you mean /machine:arm64x or /machine:arm64ec?",
            ));
        }
        _ => true,
    })
}

/// lib.exe's library for one library given alone (no objects, no
/// `/REMOVE`): the input, byte for byte.
fn copy_lone(opts: &Options, env: &Env, read: Vec<Read>, r: &mut Reporter) -> Result<(), ()> {
    if !r.write_output {
        return Ok(());
    }
    let out = output_path(opts, &read);
    let path = resolve(&env.cwd, &out);
    let written = output::write_pieces_beside(&path, &[&read[0].data]);
    // (The output may be the input: let it go first.)
    drop(read);
    if let Err(e) = written.and_then(|t| t.replace(&path)) {
        let failed = r.report(Diag::fatal(1104, format!("cannot open file '{out}'")));
        r.lines.push(format!("turbolib: {out}: {e}"));
        return failed;
    }
    Ok(())
}

/// Why a folded library wasn't used.
enum Attempt<'d> {
    /// Writing it failed (the disk, the output's place).
    Io(io::Error),
    /// It can't be used: the unfolded library is written instead.
    Unusable(String),
    /// It wouldn't be smaller than the unfolded library (laid out), which
    /// is written instead (the size guard).
    NotSmaller(Layout<'d>),
}

/// Folds `members` as `settings` say.
fn fold<'d>(
    members: &'d [Placed<'_>],
    settings: &'d Settings,
    pch_files: &'d [turbonop_fold::PchFile<'d>],
    library_name: &'d [u8],
    incremental: Option<rewrite::previous::Incremental<'d>>,
) -> rewrite::Output<'d> {
    if settings.inject == Some(Inject::Panic) {
        // On worker threads, as a panic in folding would be.
        let items = [0u8; 64];
        turbonop_par::map(&items, 1, |_| -> u8 { panic!("injected panic") });
    }
    let inputs: Vec<turbonop_fold::Input<'_>> = members
        .iter()
        .map(|m| turbonop_fold::Input {
            name: &m.name,
            data: m.data,
        })
        .collect();
    let pull = match settings.pull {
        Pull::Preserve => turbonop_fold::Pull::Preserve,
        Pull::Relaxed => turbonop_fold::Pull::Relaxed,
    };
    turbonop_fold::fold::<turbonop_fold::Coff>(
        &inputs,
        &turbonop_fold::Options {
            pull,
            fold: match (settings.fold, settings.pick) {
                (Fold::None, _) => turbonop_fold::Fold::None,
                (Fold::Identical, _) => turbonop_fold::Fold::Identical,
                (Fold::SelectAny, Pick::First) => {
                    turbonop_fold::Fold::SelectAny(turbonop_fold::Pick::First)
                }
                (Fold::SelectAny, Pick::Largest) => {
                    turbonop_fold::Fold::SelectAny(turbonop_fold::Pick::Largest)
                }
            },
            locals: match settings.locals {
                Locals::Keep => turbonop_fold::Locals::Keep,
                Locals::Copy => turbonop_fold::Locals::Copy,
                Locals::Merge => turbonop_fold::Locals::Merge,
            },
            odr: settings.report_odr,
            min_saving: settings.min_saving,
            max_members: settings.max_members,
            partial_folds: settings.partial_folds,
            moved_names: settings.moved_names,
            max_commons: settings.max_commons,
            precomp: match settings.precomp {
                Precomp::Library => rewrite::Precomp::Library { min: 2 },
                Precomp::Clustered(max) => rewrite::Precomp::Clustered {
                    min: 2,
                    max,
                    weight: turbonop_fold::coff::rewrite::precomp::cluster::WEIGHT,
                },
                Precomp::None => rewrite::Precomp::None,
            },
            precomp_min_size: settings.precomp_min_size,
            pch_files,
            library_name,
            sections: settings.sections(),
            unknown_sections: settings.stats || settings.diagnose,
            incremental,
            ..turbonop_fold::Options::DEFAULT
        },
    )
}

/// The members as written after folding: the rewritten ones in their
/// order, with the synthesized ones among them.
fn folded_finals<'d>(
    folded: &'d rewrite::Output<'_>,
    members: &'d [Placed<'_>],
    style: Style,
) -> Vec<Final<'d>> {
    let synthesized = style.object_fields(now(), false);
    let mut original = 0;
    folded
        .members
        .iter()
        .map(|m| {
            let from = (!m.synthesized).then(|| {
                original += 1;
                &members[original - 1]
            });
            Final {
                name: &m.name,
                fields: from.map_or(synthesized, |f| f.fields),
                data: &m.data,
                holes: &m.holes,
                symbol_table: m.symbol_table,
                index_only: m.index_only.as_deref(),
                index_defined: &m.index_defined,
                place: from.map_or_else(
                    || Cow::Owned(text(&m.name)),
                    |f| Cow::Borrowed(f.place.as_ref()),
                ),
            }
        })
        .collect()
}

/// The archive `finals` make: its index (the members' symbols) and
/// layout.
fn lay_out<'d>(
    flavor: Flavor,
    style: Style,
    ec: bool,
    finals: &[Final<'d>],
) -> Result<Layout<'d>, Diag> {
    let symbols = library::unique_symbol_lists(
        flavor,
        finals.len(),
        |i| finals[i].data.len() as u64,
        |i| member_symbol_list(flavor, ec, &finals[i]),
    )?;
    layout_of(flavor, style, ec, finals, symbols)
}

/// Each of `finals`' symbols for the index.
fn member_symbol_lists<'d>(
    flavor: Flavor,
    ec: bool,
    finals: &[Final<'d>],
) -> Result<Vec<MemberSymbols<'d>>, Diag> {
    // (Largest first, a member a thread: a library's members differ a
    // thousandfold in size.)
    turbonop_par::map_costed(
        finals.len(),
        |i| finals[i].data.len() as u64,
        |i| member_symbol_list(flavor, ec, &finals[i]),
    )
    .into_iter()
    .collect()
}

/// A member's symbols for the index.
fn member_symbol_list<'d>(
    flavor: Flavor,
    ec: bool,
    m: &Final<'d>,
) -> Result<MemberSymbols<'d>, Diag> {
    let mut s = library::member_symbols(flavor, &m.place, m.data, m.symbol_table, ec)?;
    if !m.index_defined.is_empty() {
        let defined: std::collections::HashSet<&[u8]> =
            m.index_defined.iter().map(Vec::as_slice).collect();
        for x in s.symbols.iter_mut().chain(s.ec_symbols.iter_mut()) {
            if defined.contains(&*x.name) {
                x.definer = turbonop_archive::coff::Definer::Defined;
            }
        }
    }
    if let Some(names) = m.index_only {
        s.symbols = names
            .iter()
            .map(|n| MemberSymbol::defined(n.as_slice()))
            .collect();
    } else {
        // Never indexed, so it loads no member of its own (see
        // LEGACY_ALIAS_DEFAULT): what a synthesized member of a library
        // an earlier turbolib folded defines, archived again unfolded.
        // (Folded again, it is gone.)
        s.symbols
            .retain(|x| *x.name != *turbonop_fold::coff::rewrite::LEGACY_ALIAS_DEFAULT);
    }
    Ok(s)
}

/// The unfolded library's members' symbols (`unfolded`), given the folded
/// library's (`finals`, of `folded`, with `symbols`): a member folding
/// passed through has the same ones, which are copied, not read again.
fn unfolded_symbols<'d>(
    flavor: Flavor,
    ec: bool,
    folded: &rewrite::Output<'_>,
    finals: &[Final<'d>],
    symbols: &[MemberSymbols<'d>],
    unfolded: &[Final<'d>],
) -> Result<Vec<MemberSymbols<'d>>, Diag> {
    let mut known: Vec<Option<&MemberSymbols<'d>>> = vec![None; unfolded.len()];
    let mut k = 0;
    for ((o, f), s) in folded.members.iter().zip(finals).zip(symbols) {
        if o.synthesized {
            continue;
        }
        if let Some(u) = unfolded.get(k)
            && f.holes.is_empty()
            && f.index_only.is_none()
            && std::ptr::eq(f.data, u.data)
        {
            known[k] = Some(s);
        }
        k += 1;
    }
    turbonop_par::map_costed(
        unfolded.len(),
        |i| known[i].map_or(unfolded[i].data.len() as u64, |_| 0),
        |i| match known[i] {
            Some(s) => Ok(s.clone()),
            None => member_symbol_list(flavor, ec, &unfolded[i]),
        },
    )
    .into_iter()
    .collect()
}

/// The unfolded library, for the size guard and the self-check: laid
/// out, or, when it is too large for the format (past 4 GiB), its size
/// and index, so that the check can read it member by member.
enum Original<'d> {
    LaidOut(Layout<'d>),
    TooLarge {
        /// Its size (as far as it was laid out, for an offset past 32 bits).
        size: u64,
        index: turbonop_archive::coff::Index<'d>,
        /// A failure other than the size, if that was it.
        error: Option<Diag>,
    },
}

/// The unfolded library of `finals`, whose symbols are `symbols`.
fn original_of<'d>(
    flavor: Flavor,
    style: Style,
    ec: bool,
    finals: &[Final<'d>],
    symbols: Vec<MemberSymbols<'d>>,
) -> Original<'d> {
    let index = library::index(flavor, symbols, ec);
    match Layout::new_sorting(
        &headers(finals),
        &index,
        style,
        SizeLimit::FourGiB,
        &par_sort,
    ) {
        Ok(l) => Original::LaidOut(l),
        Err(e) => {
            let size = match e {
                WriteError::TooLarge { size } => Some(size),
                WriteError::OffsetTooLarge { offset, .. } => Some(offset),
                _ => None,
            };
            Original::TooLarge {
                size: size.unwrap_or(0),
                index,
                error: size.is_none().then(|| write_error(flavor, &e)),
            }
        }
    }
}

/// The index's sort for the archive writer, on every thread.
fn par_sort(v: &mut Vec<u32>, cmp: &(dyn Fn(&u32, &u32) -> std::cmp::Ordering + Sync)) {
    turbonop_par::sort_by(v, cmp);
}

/// `finals`' archive headers.
fn headers<'d>(finals: &[Final<'d>]) -> Vec<MemberHeader<'d>> {
    finals
        .iter()
        .map(|m| MemberHeader {
            name: m.name,
            fields: m.fields,
            size: m.len() as u64,
        })
        .collect()
}

/// The archive of `finals`, whose symbols are `symbols`.
fn layout_of<'d>(
    flavor: Flavor,
    style: Style,
    ec: bool,
    finals: &[Final<'d>],
    symbols: Vec<MemberSymbols<'d>>,
) -> Result<Layout<'d>, Diag> {
    let index = library::index(flavor, symbols, ec);
    Layout::new_sorting(
        &headers(finals),
        &index,
        style,
        SizeLimit::FourGiB,
        &par_sort,
    )
    .map_err(|e| write_error(flavor, &e))
}

/// The self-check's options: the modes folding used.
fn verify_options(settings: &Settings) -> turbonop_verify::Options<'_> {
    use turbonop_verify as v;
    v::Options {
        pull: match settings.pull {
            Pull::Preserve => v::Pull::Preserve,
            Pull::Relaxed => v::Pull::Relaxed,
        },
        fold: match settings.fold {
            Fold::SelectAny => v::Fold::SelectAny,
            Fold::None | Fold::Identical => v::Fold::Identical,
        },
        locals: settings.locals != Locals::Keep,
        depth: match settings.verify {
            Verify::Links => v::Depth::Links,
            Verify::Full | Verify::Off => v::Depth::Full,
        },
        sections: settings.sections(),
        moved_names: settings.moved_names,
    }
}

/// Checks the folded library written at `written` against `original`, the
/// library turbolib would have written without folding, read
/// (`turbonop_verify`, in the modes folding used), and says why it fails if
/// it does; or how long reading the written library and comparing took.
fn self_check(
    original: &turbonop_verify::coff::library::Read<'_>,
    written: &output::Temp,
    options: &turbonop_verify::Options,
    settings: &Settings,
    pch_files: &[&[u8]],
) -> Result<(std::time::Duration, std::time::Duration), String> {
    use turbonop_verify::coff::library as v;
    let start = std::time::Instant::now();
    let map = turbonop_mmap::Mmap::open(written.path())
        .map_err(|e| format!("the folded library can't be read back: {e}"))?;
    let rewritten = v::read_rewritten(&map, options)?;
    let read = start.elapsed();
    let report = v::compare_with(original, &rewritten, options, pch_files);
    let compared = start.elapsed() - read;
    if settings.inject == Some(Inject::Verify)
        || (settings.inject == Some(Inject::VerifyReuse)
            && settings.previous.is_some()
            && !settings.refold)
    {
        return Err("the self-check failed: injected failure".into());
    }
    // The index checks of the unfolded library itself (lib.exe's rules for
    // its index, which `turbonop_verify` models but doesn't follow
    // everywhere: ARM64 import libraries' EC symbols, members that win a
    // name) aren't about folding; nor is the same check failing on the
    // folded library.
    let index_check = |c: &str| {
        [
            "index entries no member defines",
            "index entries naming a member other than the first definer",
            "definitions missing from the index",
            "second linker members not sorted",
            "linker members that disagree",
        ]
        .iter()
        .any(|k| c.ends_with(k))
    };
    let original_failed = |c: &str| {
        report.failed(&format!(
            "original {}",
            c.strip_prefix("rewritten ").unwrap_or(c)
        ))
    };
    match report.findings().find(|(s, c, _)| {
        *s == turbonop_verify::report::Severity::Failure
            && !(index_check(c) && (c.starts_with("original ") || original_failed(c)))
    }) {
        None => Ok((read, compared)),
        Some((_, category, f)) => Err(format!(
            "the self-check failed: {category} ({}{})",
            f.count,
            f.examples
                .first()
                .map(|e| format!(", e.g. {e}"))
                .unwrap_or_default()
        )),
    }
}

/// How long each stage took, for `--stats`.
struct Clock {
    start: std::time::Instant,
    last: std::time::Instant,
    laps: Vec<(&'static str, std::time::Duration)>,
}

impl Clock {
    fn new() -> Clock {
        let now = std::time::Instant::now();
        Clock {
            start: now,
            last: now,
            laps: Vec::new(),
        }
    }

    fn lap(&mut self, stage: &'static str) {
        let now = std::time::Instant::now();
        self.laps.push((stage, now - self.last));
        self.last = now;
    }

    fn report(&self) -> String {
        let mut s = format!("turbolib: {:.3} s:", (self.last - self.start).as_secs_f64());
        for (stage, d) in &self.laps {
            s.push_str(&format!(" {stage} {:.3}", d.as_secs_f64()));
        }
        s
    }
}

/// One member as written: after folding, its data may be new.
struct Final<'d> {
    name: &'d [u8],
    fields: Fields,
    data: &'d [u8],
    holes: &'d [(usize, &'d [u8])],
    /// Where `data` has the symbol table, if it has holes.
    symbol_table: Option<u32>,
    place: Cow<'d, str>,
    /// The index's names for it, if not those it defines (folding's).
    index_only: Option<&'d [Vec<u8>]>,
    /// Names the index lists for it as definitions, whatever its records
    /// say (folding's: `turbonop_fold::coff::rewrite::OutputMember::index_defined`).
    index_defined: &'d [Vec<u8>],
}

impl<'d> Final<'d> {
    fn bytes(&self) -> output::Bytes<'d> {
        output::Bytes {
            data: self.data,
            holes: self.holes,
        }
    }
}

impl Final<'_> {
    /// The member's length: its bytes and its holes'.
    fn len(&self) -> usize {
        self.data.len() + self.holes.iter().map(|h| h.1.len()).sum::<usize>()
    }
}

/// `--report odr`'s findings: each name whose definitions differ, with
/// the members holding each definition. Information, not warnings.
fn odr_lines(r: &rewrite::Report) -> Vec<String> {
    let mut out = vec![format!(
        "turbolib: odr: {} names with differing definitions ({} of them in one environment)",
        r.odr.len(),
        r.odr.iter().filter(|f| f.same_environment).count()
    )];
    for f in &r.odr {
        let more = match f.names.len() {
            0 | 1 => String::new(),
            n => format!(" (and {} more names)", n - 1),
        };
        out.push(format!(
            "turbolib: odr: {}{more}: {} definitions{}",
            f.names.first().map_or_else(String::new, |n| text(n)),
            f.variants.len(),
            if f.same_environment {
                ""
            } else {
                ", each in other environments (compiler options) only"
            }
        ));
        for (i, v) in f.variants.iter().enumerate() {
            let members: Vec<String> = v.members.iter().map(|m| text(m)).collect();
            out.push(format!(
                "turbolib: odr:   {}: {} bytes, selection {}: {}",
                i + 1,
                v.size,
                v.selection.0,
                members.join(", ")
            ));
        }
    }
    out
}

fn stats_lines(r: &rewrite::Report, members: &[Placed<'_>]) -> Vec<String> {
    let mb = |b: u64| b as f64 / 1_048_576.0;
    let mut out = vec![
        format!(
            "turbolib: {} members, {} fold units; {} groups folded, {} copies removed",
            r.members, r.units, r.groups, r.copies_removed
        ),
        format!(
            "turbolib: {} members rewritten, {} synthesized; {:.1} MiB to {:.1} MiB ({:.1}% saved)",
            r.rewritten,
            r.synthesized,
            mb(r.bytes_in),
            mb(r.bytes_out),
            100.0 * (1.0 - r.bytes_out as f64 / (r.bytes_in.max(1)) as f64)
        ),
    ];
    if let Some(i) = &r.incremental {
        out.push(match i.fresh {
            Some(why) => format!("turbolib: previous: folded afresh ({})", why.describe()),
            None => format!(
                "turbolib: previous: {} members kept, {} written unfolded ({} changed or \
                 new), {} removed; \
                 unfolded {:.1}% of the inputs' bytes, giving back {:.1}% of the saving",
                i.reused,
                i.hot_new + i.hot_kept,
                i.hot_new,
                i.removed,
                100.0 * i.hot_bytes as f64 / i.input_bytes.max(1) as f64,
                100.0 * i.given_back as f64 / i.saving.max(1) as f64
            ),
        });
    }
    let t = &r.times;
    out.push(format!(
        "turbolib: fold: read {:.3} definers {:.3} group {:.3} rewrite {:.3} synthesize {:.3}",
        t[0].as_secs_f64(),
        t[1].as_secs_f64(),
        t[2].as_secs_f64(),
        t[3].as_secs_f64(),
        t[4].as_secs_f64()
    ));
    let ty = &r.types;
    if ty.pchs > 0 || ty.candidates > 0 {
        out.push(format!(
            "turbolib: types: {} shared records ({:.1} MiB) in {} precompiled-types member(s); \
             {} of {} members share them ({} PCH users absorbed), {} share too little, {} unreadable; \
             their .debug$T {:.1} MiB to {:.1} MiB; {:.3} s",
            ty.shared_records,
            mb(ty.shared_bytes),
            ty.pchs,
            ty.sharing,
            ty.candidates,
            ty.absorbed,
            ty.nothing_shared,
            ty.unreadable,
            mb(ty.types_before),
            mb(ty.types_after),
            ty.time.as_secs_f64()
        ));
        if let Some(w) = &ty.first_unreadable {
            out.push(format!("turbolib: types: the first unreadable: {w}"));
        }
        for c in &ty.clusters {
            let model = |x: &turbonop_fold::coff::rewrite::precomp::cluster::Cost| {
                format!(
                    "{:.1} MiB, {:.1} MiB per link",
                    mb(x.library),
                    mb(x.per_link())
                )
            };
            let tried: Vec<String> = c
                .tried
                .iter()
                .map(|(t, x)| format!("{t}: {}", model(x)))
                .collect();
            out.push(format!(
                "turbolib: types: clustered (machine {:#06x}): {} group(s) of {} members, {} out; \
                 the model's shared-type bytes and reads: {} (one group: {}; none: {}); tried {}",
                c.machine,
                c.groups,
                c.members,
                c.out,
                model(&c.cost),
                model(&c.library),
                model(&c.none),
                tried.join("; ")
            ));
        }
    }
    let x = &r.external;
    if x.files > 0 {
        out.push(format!(
            "turbolib: pch: {} file(s), {} object(s) in them; {} PCH object(s) a member names, {} used",
            x.files,
            x.objects,
            x.pchs.len(),
            x.pchs.iter().filter(|p| p.decision.used()).count()
        ));
        for f in &x.unreadable {
            out.push(format!(
                "turbolib: pch: {}: neither an object nor a library",
                text(f)
            ));
        }
        for p in &x.pchs {
            out.push(format!(
                "turbolib: pch: signature {:#010x}, {}{}: {} user(s) ({} naming it, {} /Yl-); its records {} bytes; cost {} bytes, saving {} bytes ({} of it folding's, estimated), net {}; {}",
                p.signature,
                text(&p.file),
                p.member
                    .as_ref()
                    .map(|m| format!("({})", text(m)))
                    .unwrap_or_default(),
                p.named_users + p.unnamed_users,
                p.named_users,
                p.unnamed_users,
                p.bytes,
                p.cost,
                p.saving,
                p.fold_saving,
                p.net(),
                p.decision.describe()
            ));
        }
    }
    if r.differing_groups > 0 || !r.mismatches.is_empty() {
        out.push(format!(
            "turbolib: select-any: {} groups folded whose copies differ; {} names whose SAME_SIZE or EXACT_MATCH copies disagree, left as they are",
            r.differing_groups,
            r.mismatches.len()
        ));
        for x in &r.mismatches {
            let copies: Vec<String> = x
                .copies
                .iter()
                .map(|&(m, size, checksum)| {
                    format!(
                        "{} ({size} bytes, checksum {checksum:#010x})",
                        members.get(m).map_or_else(String::new, |p| text(&p.name))
                    )
                })
                .collect();
            out.push(format!(
                "turbolib: select-any: {} (selection {}): {}",
                x.names.first().map_or_else(String::new, |n| text(n)),
                x.selection.0,
                copies.join(", ")
            ));
        }
    }
    let l = &r.locals;
    if l.units_copied + l.pieces_copied + l.absorbed > 0 {
        out.push(format!(
            "turbolib: locals: {} local units and {} pieces copied ({:.1} MiB); {} local units moved with what reaches them ({:.1} MiB)",
            l.units_copied,
            l.pieces_copied,
            mb(l.bytes_copied),
            l.absorbed,
            mb(l.absorbed_bytes)
        ));
    }
    for (why, n) in &r.passed_through {
        out.push(format!(
            "turbolib: {n} members passed through: {}",
            why.describe()
        ));
    }
    for (why, n) in &r.not_folded {
        out.push(format!(
            "turbolib: {n} copies not folded: {}",
            why.describe()
        ));
    }
    if let Some(b) = &r.budget {
        out.push(format!(
            "turbolib: max-members: {} synthesized members chosen of {} (limit {}, {} candidate sets); {} groups folded partially, keeping {} copies; {} groups not folded ({} copies); estimated saving {} bytes of {}",
            b.chosen,
            b.before,
            b.limit,
            b.candidates,
            b.partial_groups,
            b.kept_copies,
            b.dropped_groups,
            b.dropped_copies,
            b.estimate_after,
            b.estimate_before
        ));
    }
    if r.small_members > 0 || r.net_saving != 0 {
        out.push(format!(
            "turbolib: min-saving: {} synthesized members not made ({} of them made and measured first), {} made again under new names; the members made save at least {} bytes, net",
            r.small_members, r.small_members_measured, r.remade, r.net_saving
        ));
    }
    out.extend(unknown_section_lines(r));
    let x = &r.index_changes;
    if x.names > 0 {
        out.push(format!(
            "turbolib: pull=relaxed: synthesized members took the index entries of {} names from {} members; {} of those members have side effects (or were passed through, their side effects unread)",
            x.names,
            x.members,
            x.with_side_effects.len()
        ));
        for e in &x.with_side_effects {
            const SHOWN: usize = 5;
            let shown: Vec<String> = e.names.iter().take(SHOWN).map(|n| text(n)).collect();
            out.push(format!(
                "turbolib: pull=relaxed: {} ({}): {} names: {}{}",
                member_name(members, e.member),
                side_effects_why(e),
                e.names.len(),
                shown.join(", "),
                if e.names.len() > SHOWN { ", ..." } else { "" }
            ));
        }
    }
    out
}

/// `--stats`' lines for the section names that kept members from folding
/// (`sections=` declares them), most bytes first.
fn unknown_section_lines(r: &rewrite::Report) -> Vec<String> {
    let mut out = Vec::new();
    if r.unknown_sections.is_empty() {
        return out;
    }
    let members = r
        .passed_through
        .get(&rewrite::Unfoldable::UnknownSection)
        .copied()
        .unwrap_or(0);
    out.push(format!(
        "turbolib: unknown sections: {} names kept {members} members from folding (declare them with sections=<pattern>:data or :initializers)",
        r.unknown_sections.len()
    ));
    for u in &r.unknown_sections {
        out.push(format!(
            "turbolib: unknown section {}: {} members ({} with no other unknown section), {} bytes of copies left unfolded",
            text(&u.name),
            u.members,
            u.alone,
            u.bytes
        ));
    }
    out
}

/// A member's name, for a report.
fn member_name(members: &[Placed<'_>], m: usize) -> String {
    members.get(m).map_or_else(String::new, |p| text(&p.name))
}

/// Why a member that lost index entries under `pull=relaxed` is listed.
fn side_effects_why(e: &rewrite::EntriesTaken) -> String {
    match e.passed_through {
        Some(why) => format!("passed through: {}", why.describe()),
        None => "side effects".into(),
    }
}

/// `diagnose`'s lines: every name a synthesized member took the index
/// entry of from a member with side effects (`pull=relaxed`), and (with
/// `sections`, when `stats` doesn't print them) the section names that
/// kept members from folding.
fn diagnose_lines(r: &rewrite::Report, members: &[Placed<'_>], sections: bool) -> Vec<String> {
    let mut out = if sections {
        unknown_section_lines(r)
    } else {
        Vec::new()
    };
    for e in &r.index_changes.with_side_effects {
        let member = member_name(members, e.member);
        let why = side_effects_why(e);
        for n in &e.names {
            out.push(format!(
                "turbolib: pull=relaxed: {member} ({why}) no longer named by the index for {}",
                text(n)
            ));
        }
    }
    out
}

/// How messages name an input file: `lib.exe` by its file name alone
/// (measured: `sub\a.obj` and `d/x.lib(b.obj)` are `a.obj` and
/// `x.lib(b.obj)` in LNK4006), `llvm-lib` as given.
fn shown_file(flavor: Flavor, name: &str) -> String {
    match flavor {
        Flavor::Lib => name.rsplit(['\\', '/']).next().unwrap_or(name).to_string(),
        Flavor::LlvmLib => name.to_string(),
    }
}

/// One output member, before writing.
struct Placed<'d> {
    name: Vec<u8>,
    fields: Fields,
    data: &'d [u8],
    /// How messages name it: `a.obj`, or `x.lib(a.obj)`.
    place: String,
}

fn trim(field: &[u8]) -> &[u8] {
    let end = field.iter().rposition(|&b| b != b' ').map_or(0, |p| p + 1);
    &field[..end]
}

/// Seconds since 1970, now.
pub(super) fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// A file's last-written time (seconds since 1970) and whether it is
/// read-only.
fn file_time(path: &Path) -> (u64, bool) {
    let Ok(meta) = std::fs::metadata(path) else {
        return (0, false);
    };
    let mtime = meta
        .modified()
        .ok()
        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
        .map_or(0, |d| d.as_secs());
    (mtime, meta.permissions().readonly())
}

/// What a library folded with `previous` depends on besides its inputs:
/// turbolib itself (its version, and its executable's size and time, so
/// that another build of it folds afresh), and the settings that shape the
/// output (the PCH files' paths among them). Not the PCH files' bytes: a
/// member compiled against a PCH that changed since is recompiled, and so
/// written unfolded, naming the new PCH; one that wasn't still names the
/// records the library's precompiled-types member took from the old one.
/// A previous library whose state has another fingerprint is folded
/// afresh.
fn fingerprint(settings: &Settings) -> u128 {
    use std::hash::{Hash, Hasher};
    // (Those that don't change the output left out.)
    let mut shaping = settings.clone();
    shaping.previous = None;
    shaping.previous_waste = 0;
    shaping.threads = None;
    shaping.diagnose = false;
    shaping.stats = false;
    shaping.verify = Verify::Off;
    shaping.strict = false;
    shaping.report_odr = false;
    // (Nor a one-time request, nor a test's failure.)
    shaping.refold = false;
    shaping.inject = None;
    let exe = std::env::current_exe()
        .ok()
        .map(|p| {
            let len = std::fs::metadata(&p).map_or(0, |m| m.len());
            (len, file_time(&p).0)
        })
        .unwrap_or_default();
    let half = |part: u64| {
        let mut h = std::collections::hash_map::DefaultHasher::new();
        part.hash(&mut h);
        env!("CARGO_PKG_VERSION").hash(&mut h);
        exe.hash(&mut h);
        format!("{shaping:?}").hash(&mut h);
        h.finish()
    };
    (u128::from(half(1)) << 64) | u128::from(half(2))
}

/// A library's file name (of `path`), in lower case (Windows names
/// ignore case): what the names of the members turbolib makes in it are
/// made from (see `turbonop_fold::Options::library_name`).
fn library_file_name(path: &str) -> Vec<u8> {
    let base = path.rfind(['\\', '/']).map_or(0, |i| i + 1);
    path[base..].to_ascii_lowercase().into_bytes()
}

/// `/OUT`, or the first input's name with `.lib` for its extension (as
/// both tools name it).
fn output_path(opts: &Options, read: &[Read]) -> String {
    if let Some(o) = &opts.out {
        return o.clone();
    }
    let first = &read[0].name;
    let base = first.rfind(['\\', '/']).map_or(0, |i| i + 1);
    match first[base..].rfind('.') {
        Some(dot) => format!("{}.lib", &first[..base + dot]),
        None => format!("{first}.lib"),
    }
}

fn write_error(flavor: Flavor, e: &WriteError) -> Diag {
    match (flavor, e) {
        (Flavor::Lib, WriteError::TooLarge { size }) => Diag::fatal(
            1248,
            format!("image size ({size:X}) exceeds maximum allowable size (FFFFFFFF)"),
        ),
        (Flavor::Lib, WriteError::TooManyMembers { .. }) => {
            Diag::fatal(1189, "library limit of 65535 objects exceeded")
        }
        (Flavor::Lib, e) => Diag::fatal(1104, format!("cannot write the library: {e}")),
        (Flavor::LlvmLib, e) => Diag::llvm(Kind::Fatal, e.to_string()),
    }
}

fn help(flavor: Flavor) -> String {
    let tool = match flavor {
        Flavor::Lib => "lib.exe",
        Flavor::LlvmLib => "llvm-lib",
    };
    format!(
        "usage: lib [options] [files]\n\n\
         turbolib, run as {tool}, takes {tool}'s options. turbolib's own are\n\
         /TURBOLIB:<option>; see docs/turbolib.md."
    )
}

#[cfg(test)]
#[path = "run_tests.rs"]
mod tests;

//! Running an `ar` personality: what it reads, writes, prints, and
//! returns. The operations are each family's ([`super::gnu`],
//! [`super::llvm`]); this module has what they share: the environment, the
//! run's output, the members to write ([`Item`]), and writing an archive
//! from them ([`Plan`]), folded when turbonop-lib's options ask for it
//! ([`super::fold`]).

use std::collections::BTreeMap;
use std::fs::File;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use turbonop_archive::unix::{self, Archiver, Dialect, Entry, Layout, Options};
use turbonop_archive::{Fields, IndexSymbol};
use turbonop_mmap::Mmap;

use super::args::Flavor;
use crate::settings::Settings;

/// Standard input, for `-M`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub enum Stdin {
    /// Not read.
    #[default]
    None,
    /// What it holds (tests' scripts).
    #[cfg_attr(not(test), expect(dead_code))]
    Bytes(Vec<u8>),
    /// The process's, read when a script needs it (a line at a time from
    /// a terminal).
    Process,
}

/// The environment a run sees.
#[derive(Clone, Debug, Default)]
pub struct Env {
    /// The current directory, against which relative paths are read.
    pub cwd: PathBuf,
    /// `TURBOLIB_OPTIONS`: turbonop-lib's own options, read before the
    /// command line's.
    pub turbonop_lib_options: Option<String>,
    /// The variables the tools read: `TZ`, `POSIXLY_CORRECT`,
    /// `SOURCE_DATE_EPOCH`, `SYM64_THRESHOLD`.
    pub vars: BTreeMap<String, String>,
    /// Standard input.
    pub stdin: Stdin,
    /// The time now, in seconds since 1970 (`None`: the clock's).
    pub now: Option<i64>,
}

/// The variables [`Env::vars`] holds.
const VARS: &[&str] = &[
    "TZ",
    "POSIXLY_CORRECT",
    "SOURCE_DATE_EPOCH",
    "SYM64_THRESHOLD",
];

impl Env {
    /// The process's environment; with `stdin`, its standard input too
    /// (read only when an MRI script needs it).
    pub fn from_process(stdin: bool) -> Env {
        let stdin = if stdin { Stdin::Process } else { Stdin::None };
        Env {
            cwd: std::env::current_dir().unwrap_or_default(),
            turbonop_lib_options: std::env::var("TURBOLIB_OPTIONS").ok(),
            vars: VARS
                .iter()
                .filter_map(|v| Some(((*v).to_string(), std::env::var(v).ok()?)))
                .collect(),
            stdin,
            now: None,
        }
    }

    /// A variable's value.
    pub fn var(&self, name: &str) -> Option<&str> {
        self.vars.get(name).map(String::as_str)
    }

    /// The time now.
    pub fn now(&self) -> i64 {
        self.now.unwrap_or_else(|| {
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
        })
    }

    /// `path` against the current directory.
    pub fn path(&self, path: &str) -> PathBuf {
        self.cwd.join(path)
    }
}

/// What a run printed and returned.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Outcome {
    pub stdout: Vec<u8>,
    pub stderr: String,
    pub exit: i32,
}

/// An error that ends a run, its text (without the newline).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Fatal(pub String);

/// A run that has stopped: its messages are printed, and it exits with
/// this status.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Stop(pub i32);

/// One run: its flavor, its name, and what it prints.
pub struct Run<'e> {
    pub flavor: Flavor,
    /// `argv[0]`, as given.
    pub prog: String,
    pub env: &'e Env,
    pub stdout: Vec<u8>,
    pub stderr: String,
    /// turbonop-lib's options.
    pub settings: Settings,
    /// In an MRI script, the line being run (`llvm-ar`'s errors say it).
    pub script_line: Option<usize>,
    start: std::time::Instant,
    last: std::time::Instant,
    laps: Vec<(&'static str, std::time::Duration)>,
}

impl<'e> Run<'e> {
    pub fn new(flavor: Flavor, argv0: &str, env: &'e Env) -> Self {
        let now = std::time::Instant::now();
        Run {
            flavor,
            prog: argv0.to_string(),
            env,
            stdout: Vec::new(),
            stderr: String::new(),
            settings: Settings::default(),
            script_line: None,
            start: now,
            last: now,
            laps: Vec::new(),
        }
    }

    /// Notes that `what` is done (for `--stats`).
    pub fn stage(&mut self, what: &'static str) {
        let now = std::time::Instant::now();
        self.laps.push((what, now - self.last));
        self.last = now;
    }

    /// The stages' times, as `--stats` prints them.
    pub fn stages(&self) -> String {
        let mut s = format!(
            "turbonop-lib: {:.3} s:",
            (self.last - self.start).as_secs_f64()
        );
        for (what, d) in &self.laps {
            s.push_str(&format!(" {what} {:.3}", d.as_secs_f64()));
        }
        s
    }

    /// Whose conventions the run writes.
    pub fn archiver(&self) -> Archiver {
        if self.flavor.is_llvm() {
            Archiver::LlvmAr
        } else {
            Archiver::GnuAr
        }
    }

    /// Prints `text` on standard error, as a line.
    pub fn line(&mut self, text: &str) {
        self.stderr.push_str(text);
        self.stderr.push('\n');
    }

    /// An error's line, `llvm-ar`'s for every personality: `PROG: error:
    /// MSG`, in an MRI script `PROG: error: script line N: MSG`.
    pub fn error_line(&self, text: &str) -> String {
        match self.script_line {
            Some(n) => format!("{}: error: script line {n}: {text}", self.prog),
            None => format!("{}: error: {text}", self.prog),
        }
    }

    /// Prints an error's line ([`Run::error_line`]).
    pub fn error(&mut self, text: &str) {
        let line = self.error_line(text);
        self.line(&line);
    }

    /// A warning's line, `llvm-ar`'s for every personality.
    pub fn warning(&mut self, text: &str) {
        let line = format!("{}: warning: {text}", self.prog);
        self.line(&line);
    }

    /// An error line, and the status it stops with.
    pub fn fail(&mut self, text: &str, code: i32) -> Stop {
        self.error(text);
        Stop(code)
    }
}

/// Runs the personality `flavor` on `args`, named `argv0`.
pub fn run(flavor: Flavor, argv0: &str, args: &[String], env: &Env) -> Outcome {
    let mut r = Run::new(flavor, argv0, env);
    let exit = match flavor {
        Flavor::GnuAr => super::gnu::ar(&mut r, args),
        Flavor::GnuRanlib => super::gnu::ranlib(&mut r, args),
        Flavor::LlvmAr => super::llvm::ar(&mut r, args),
        Flavor::LlvmRanlib => super::llvm::ranlib(&mut r, args),
    };
    Outcome {
        stdout: r.stdout,
        stderr: r.stderr,
        exit,
    }
}

/// Applies turbonop-lib's options: `TURBOLIB_OPTIONS`'s, then `options` (the
/// command line's).
pub fn apply_settings(r: &mut Run<'_>, options: &[String]) -> Result<(), String> {
    let mut s = Settings::default();
    if let Some(text) = &r.env.turbonop_lib_options {
        s.apply_env(text)
            .map_err(|e| format!("TURBOLIB_OPTIONS: {e}"))?;
    }
    for o in options {
        s.apply(o)?;
    }
    s.finish(crate::settings::Format::Elf)?;
    if let Some(n) = s.threads {
        turbonop_par::set_threads(n);
    }
    r.settings = s;
    Ok(())
}

/// The bytes of a member, in a mapped file.
#[derive(Clone, Debug)]
pub struct Bytes {
    pub map: Arc<Mmap>,
    pub start: usize,
    pub len: usize,
}

impl Bytes {
    /// The whole of `map`.
    pub fn all(map: Arc<Mmap>) -> Self {
        let len = map.as_slice().len();
        Bytes { map, start: 0, len }
    }

    pub fn slice(&self) -> &[u8] {
        let d = self.map.as_slice();
        let s = self.start.min(d.len());
        &d[s..s.saturating_add(self.len).min(d.len())]
    }
}

/// A member folding rewrote: its bytes as pieces, most of them its
/// input's, and the symbols the index takes from it, if folding knows
/// them.
#[derive(Clone, Debug, Default)]
pub struct Folded {
    /// Bytes made for it.
    pub made: Vec<Vec<u8>>,
    /// Its pieces: `(None, start, len)` its input's bytes, `(Some(k),
    /// start, len)` `made[k]`'s.
    pub pieces: Vec<(Option<usize>, usize, usize)>,
    /// Its size.
    pub size: u64,
    /// The index's symbols for it, by archiver (GNU's, LLVM's), when
    /// folding computed them.
    pub symbols: Option<Vec<Vec<u8>>>,
}

/// A member to write.
#[derive(Clone, Debug)]
pub struct Item {
    /// Its name as stored.
    pub name: String,
    /// A GNU thin archive's member of a regular archive: its header's
    /// offset there.
    pub origin: Option<u64>,
    /// Its header's fields.
    pub fields: Fields,
    /// Its size.
    pub size: u64,
    /// Its bytes (a thin member's: its file's, read for the index).
    pub bytes: Option<Bytes>,
    /// Its bytes after folding, if folding rewrote it.
    pub folded: Option<Arc<Folded>>,
}

impl Item {
    /// Its bytes (before folding).
    pub fn data(&self) -> &[u8] {
        self.bytes.as_ref().map_or(&[], Bytes::slice)
    }

    /// Its bytes as written, in pieces.
    pub fn parts(&self) -> Vec<&[u8]> {
        match &self.folded {
            None => vec![self.data()],
            Some(f) => {
                let input = self.data();
                f.pieces
                    .iter()
                    .map(|&(buffer, start, len)| match buffer {
                        None => input.get(start..start + len).unwrap_or(&[]),
                        Some(k) => f
                            .made
                            .get(k)
                            .and_then(|m| m.get(start..start + len))
                            .unwrap_or(&[]),
                    })
                    .collect()
            }
        }
    }

    /// Its bytes as written, gathered.
    pub fn gathered(&self) -> std::borrow::Cow<'_, [u8]> {
        match &self.folded {
            None => std::borrow::Cow::Borrowed(self.data()),
            Some(_) => std::borrow::Cow::Owned(self.parts().concat()),
        }
    }
}

/// An archive to write.
#[derive(Clone, Debug)]
pub struct Plan {
    pub members: Vec<Item>,
    pub thin: bool,
    pub dialect: Dialect,
    /// Whether to write an index.
    pub symtab: bool,
    pub deterministic: bool,
}

/// The text of an I/O error as C's `strerror` words it.
pub fn io_text(e: &std::io::Error) -> String {
    use std::io::ErrorKind as K;
    #[cfg(unix)]
    if let Some(n) = e.raw_os_error() {
        let t = match n {
            1 => "Operation not permitted",
            2 => "No such file or directory",
            5 => "Input/output error",
            13 => "Permission denied",
            16 => "Device or resource busy",
            17 => "File exists",
            18 => "Invalid cross-device link",
            20 => "Not a directory",
            21 => "Is a directory",
            22 => "Invalid argument",
            24 => "Too many open files",
            26 => "Text file busy",
            27 => "File too large",
            28 => "No space left on device",
            30 => "Read-only file system",
            36 => "File name too long",
            40 => "Too many levels of symbolic links",
            _ => "",
        };
        if !t.is_empty() {
            return t.to_string();
        }
    }
    match e.kind() {
        K::NotFound => "No such file or directory".into(),
        K::PermissionDenied => "Permission denied".into(),
        K::AlreadyExists => "File exists".into(),
        K::IsADirectory => "Is a directory".into(),
        K::NotADirectory => "Not a directory".into(),
        K::StorageFull => "No space left on device".into(),
        K::ReadOnlyFilesystem => "Read-only file system".into(),
        K::InvalidFilename => "File name too long".into(),
        _ => {
            let s = e.to_string();
            match s.find(" (os error") {
                Some(i) => s[..i].to_string(),
                None => s,
            }
        }
    }
}

/// A file's times, owner, and mode.
pub struct Stat {
    pub mtime: i64,
    pub uid: u64,
    pub gid: u64,
    /// `st_mode`, file type included.
    pub mode: u32,
}

impl Stat {
    pub fn of(meta: &std::fs::Metadata) -> Stat {
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            Stat {
                mtime: meta.mtime(),
                uid: u64::from(meta.uid()),
                gid: u64::from(meta.gid()),
                mode: meta.mode(),
            }
        }
        #[cfg(not(unix))]
        {
            let mtime = meta
                .modified()
                .ok()
                .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                .map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(0));
            Stat {
                mtime,
                uid: 0,
                gid: 0,
                mode: if meta.permissions().readonly() {
                    0o100_444
                } else {
                    0o100_644
                },
            }
        }
    }
}

/// Header fields from texts.
pub fn fields(date: &str, uid: &str, gid: &str, mode: &str) -> Fields {
    Fields::new(
        date.as_bytes(),
        uid.as_bytes(),
        gid.as_bytes(),
        mode.as_bytes(),
    )
    .unwrap_or(Fields::BLANK)
}

/// Deterministic mode's fields: 0, 0, 0, 644 (F7).
pub fn deterministic_fields() -> Fields {
    fields("0", "0", "0", "644")
}

/// A new member's fields: deterministic, or (`U`) the file's: GNU `ar`'s
/// date (`SOURCE_DATE_EPOCH`'s, else the time now for a file of mtime 0)
/// and whole mode, `llvm-ar`'s mtime and permission bits (F9, F10, C81,
/// C83).
pub fn new_fields(r: &Run<'_>, meta: &std::fs::Metadata, deterministic: bool) -> Fields {
    if deterministic {
        return deterministic_fields();
    }
    let s = Stat::of(meta);
    if r.flavor.is_llvm() {
        fields(
            &s.mtime.to_string(),
            &(s.uid % 1_000_000).to_string(),
            &(s.gid % 1_000_000).to_string(),
            &format!("{:o}", s.mode & 0o7777),
        )
    } else {
        let date = match r.env.var("SOURCE_DATE_EPOCH") {
            Some(v) => strtoll(v),
            None if s.mtime == 0 => r.env.now(),
            None => s.mtime,
        };
        fields(
            &date.to_string(),
            &s.uid.to_string(),
            &s.gid.to_string(),
            &format!("{:o}", s.mode),
        )
    }
}

/// C's `strtoll` of a decimal: leading blanks, a sign, digits (none: 0).
pub fn strtoll(s: &str) -> i64 {
    let t = s.trim_start();
    let (neg, t) = match t.as_bytes().first() {
        Some(b'-') => (true, &t[1..]),
        Some(b'+') => (false, &t[1..]),
        _ => (false, t),
    };
    let n = t.bytes().take_while(u8::is_ascii_digit).fold(0i64, |a, b| {
        a.saturating_mul(10).saturating_add(i64::from(b - b'0'))
    });
    if neg { -n } else { n }
}

/// The mapped inputs among `items`, sorted for `output::Sources`.
pub fn sources<'a>(items: &'a [Item], maps: &mut Vec<(&'a [u8], &'a File)>) {
    for i in items {
        if let Some(b) = &i.bytes
            && let Some(f) = b.map.file()
        {
            maps.push((b.map.as_slice(), f));
        }
    }
    crate::output::Sources::sort(maps);
}

/// The index's symbols of `items` as the run's archiver lists them (each
/// member's computed on every core), and whether any is an object; or the
/// line for the first that can't be read.
fn index(r: &Run<'_>, items: &[Item]) -> Result<Option<Vec<IndexSymbol<'static>>>, String> {
    let archiver = r.archiver();
    let lists = turbonop_par::map(items, 4, |m| -> Result<(bool, Vec<Vec<u8>>), String> {
        if let Some(f) = &m.folded
            && let Some(s) = &f.symbols
        {
            return Ok((true, s.clone()));
        }
        let data = m.gathered();
        match unix::symbols::member_symbols(&data, archiver) {
            Ok(s) => Ok((
                s.object,
                s.symbols
                    .into_iter()
                    .map(std::borrow::Cow::into_owned)
                    .collect(),
            )),
            Err(e) => Err(format!("{}: {e}", m.name)),
        }
    });
    let mut out = Vec::new();
    let mut objects = false;
    for (i, l) in lists.into_iter().enumerate() {
        let (object, names) = l?;
        objects |= object;
        let member = u32::try_from(i).unwrap_or(u32::MAX);
        out.extend(names.into_iter().map(|n| IndexSymbol {
            name: std::borrow::Cow::Owned(n),
            member,
        }));
    }
    Ok(objects.then_some(out))
}

/// The options `plan` is written with.
fn options(r: &Run<'_>, plan: &Plan) -> Options {
    let mut o = Options::new(r.archiver(), plan.dialect);
    o.thin = plan.thin;
    o.index = plan.symtab;
    o.deterministic = plan.deterministic;
    o.now = r.env.now();
    if r.flavor.is_llvm() {
        o.sym64_threshold = r.env.var("SYM64_THRESHOLD").and_then(|v| v.parse().ok());
    }
    o
}

/// The error line for an archive `output` that can't be written.
fn write_error(r: &Run<'_>, output: &str, e: &str) -> Fatal {
    Fatal(r.error_line(&format!("{output}: {e}")))
}

/// Lays out `plan`'s archive, folded if the settings say so: the layout,
/// and the members as laid out.
pub fn lay_out(r: &mut Run<'_>, output: &str, plan: Plan) -> Result<(Layout, Vec<Item>), Fatal> {
    let plan = super::fold::fold(r, output, plan)?;
    lay_out_as_is(r, output, &plan).map(|l| (l, plan.members))
}

/// Lays out `plan`'s archive as it is.
pub fn lay_out_as_is(r: &mut Run<'_>, output: &str, plan: &Plan) -> Result<Layout, Fatal> {
    let symbols = if plan.symtab {
        index(r, &plan.members).map_err(|e| write_error(r, output, &e))?
    } else {
        None
    };
    r.stage("the index");
    let entries: Vec<Entry<'_>> = plan
        .members
        .iter()
        .map(|m| Entry {
            name: m.name.as_bytes(),
            origin: m.origin,
            fields: m.fields,
            size: m.folded.as_ref().map_or(m.size, |f| f.size),
        })
        .collect();
    unix::layout(&entries, symbols.as_deref(), &options(r, plan))
        .map_err(|e| write_error(r, output, &e.to_string()))
}

/// Writes `plan`'s archive to `output` (beside it, then renamed over it).
pub fn write_plan(r: &mut Run<'_>, output: &str, plan: Plan) -> Result<(), Fatal> {
    let (layout, members) = lay_out(r, output, plan)?;
    write_laid_out(r, output, &layout, members)
}

/// Writes an archive laid out, from its members' bytes.
pub fn write_laid_out(
    r: &mut Run<'_>,
    output: &str,
    layout: &Layout,
    members: Vec<Item>,
) -> Result<(), Fatal> {
    let path = r.env.path(output);
    let parts: Vec<Vec<&[u8]>> = members.iter().map(Item::parts).collect();
    let mut pieces = Vec::new();
    let io = |r: &Run<'_>, e: std::io::Error| write_error(r, output, &io_text(&e));
    crate::output::unix_pieces(layout, &parts, &mut pieces).map_err(|e| io(r, e))?;
    let mut maps = Vec::new();
    sources(&members, &mut maps);
    let temp =
        crate::output::write_pieces_from_beside(&path, &pieces, crate::output::Sources::new(&maps))
            .map_err(|e| io(r, e))?;
    r.stage("writing");
    drop(maps);
    drop(pieces);
    drop(parts);
    drop(members);
    temp.replace(&path).map_err(|e| io(r, e))?;
    r.stage("renaming");
    if r.settings.stats {
        let s = r.stages();
        r.line(&s);
    }
    Ok(())
}

/// Maps a file (`None` and the error if it can't be).
pub fn map(path: &Path) -> std::io::Result<Arc<Mmap>> {
    Mmap::open(path).map(Arc::new)
}

/// A path's last component (`/` separated; `\` too on Windows).
pub fn base_name(path: &str) -> &str {
    let seps: &[char] = if cfg!(windows) { &['/', '\\'] } else { &['/'] };
    path.rsplit(seps).next().unwrap_or(path)
}

/// `path` made absolute against `cwd` and its `.` and `..` removed
/// (`canonicalizePath`).
fn canonical(cwd: &Path, path: &str) -> Vec<String> {
    let full = if Path::new(path).is_absolute() {
        PathBuf::from(path)
    } else {
        cwd.join(path)
    };
    let mut out: Vec<String> = Vec::new();
    for c in full.components() {
        match c {
            std::path::Component::Normal(n) => out.push(n.to_string_lossy().into_owned()),
            std::path::Component::ParentDir => {
                out.pop();
            }
            std::path::Component::RootDir | std::path::Component::Prefix(_) => out.clear(),
            std::path::Component::CurDir => {}
        }
    }
    out
}

/// The path to `to` from the directory of the archive `archive`
/// (`computeArchiveRelativePath`, F55): `..` up to their common part, then
/// down, with `/`.
pub fn relative_to_archive(cwd: &Path, archive: &str, to: &str) -> String {
    let to = canonical(cwd, to);
    let mut from = canonical(cwd, archive);
    from.pop();
    let common = from.iter().zip(&to).take_while(|(a, b)| a == b).count();
    let mut parts: Vec<&str> = vec![".."; from.len() - common];
    parts.extend(to[common..].iter().map(String::as_str));
    parts.join("/")
}

/// A thin archive member's file: its path against the current directory
/// (its name is relative to the archive's directory, F55).
pub fn thin_member_path(archive: &str, name: &str) -> String {
    if Path::new(name).is_absolute() {
        return name.to_string();
    }
    match archive.rfind('/') {
        Some(i) => format!("{}/{name}", &archive[..i]),
        None => name.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn relative_paths() {
        let cwd = Path::new(if cfg!(windows) { "C:\\w" } else { "/w" });
        assert_eq!(relative_to_archive(cwd, "lib/t.a", "sub/b.o"), "../sub/b.o");
        assert_eq!(relative_to_archive(cwd, "here.a", "a.o"), "a.o");
        assert_eq!(relative_to_archive(cwd, "lib/t.a", "lib/x/../n.a"), "n.a");
        assert_eq!(thin_member_path("sub/th2.a", "../a"), "sub/../a");
        assert_eq!(thin_member_path("th.a", "a"), "a");
        assert_eq!(strtoll(" -5x"), -5);
        assert_eq!(strtoll("abc"), 0);
    }
}

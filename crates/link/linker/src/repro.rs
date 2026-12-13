//! Repro cases, as link.exe makes them (`/LINKREPRO:dir`, or the
//! `LINK_REPRO` variable): a copy of every file the link read, in `dir`,
//! with `link.rsp` (the command line that links them again there) and
//! `env.setting` (the environment); made whatever the link's outcome, so
//! that a failure can be reproduced. Also `/LINKREPROTARGET` (only for
//! that output), `/ONFAILREPRO` (only a failed link's), and
//! `/LINKREPROFULLPATHRSP` (the inputs' full paths). What link.exe 14.52
//! writes, measured, is described in `docs/turbonop-link.md`.

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError};

use crate::args::Arg;
use crate::config::Config;
use crate::resolve::LinkError;

/// A file the link read, as a repro case needs to know it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Read {
    /// One of the command line's inputs (an object, a library, a `.res`),
    /// where it was opened: as named, or found in a library directory.
    Input {
        /// Its path, as opened.
        path: PathBuf,
    },
    /// The library a `/WHOLEARCHIVE:given` names that no input is (added
    /// after the inputs).
    WholeArchive {
        /// As the option names it.
        given: String,
        /// Where it was found.
        path: PathBuf,
    },
    /// A default library (`/DEFAULTLIB:given`, or an object's directive),
    /// found where libraries are searched for.
    DefaultLib {
        /// As named.
        given: String,
        /// Where it was found.
        path: PathBuf,
    },
    /// A type server (a `/Zi` object's PDB), where it was found.
    TypeServer {
        /// Its path, as opened.
        path: PathBuf,
    },
}

impl Read {
    fn path(&self) -> &Path {
        match self {
            Read::Input { path }
            | Read::WholeArchive { path, .. }
            | Read::DefaultLib { path, .. }
            | Read::TypeServer { path } => path,
        }
    }
}

/// The files a link read, in order, noted as it reads them (shared by the
/// link's threads; a configuration's clones note into the same list).
#[derive(Clone, Debug, Default)]
pub struct Reads(Arc<Mutex<Vec<Read>>>);

impl Reads {
    /// Notes `read`.
    pub fn note(&self, read: Read) {
        self.0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(read);
    }

    /// What was noted, in order.
    pub fn all(&self) -> Vec<Read> {
        self.0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }
}

/// How type servers are looked for: `/PDBMAP`'s maps, and where to note
/// those read (a repro case's).
#[derive(Clone, Copy, Debug, Default)]
pub struct ServerLookup<'a> {
    /// `/PDBMAP:from=to`s.
    pub maps: &'a [(String, PathBuf)],
    /// Where to note each type server read, if anywhere.
    pub reads: Option<&'a Reads>,
    /// The PDB the link writes: a type server may be beside it.
    pub pdb: Option<&'a Path>,
}

impl ServerLookup<'_> {
    /// Where to read a type server that would be at `path`: the `to` of
    /// the first `/PDBMAP` whose `from` is `path` (as named or made full;
    /// letters' case and `/` or `\` aside), else `path`.
    pub fn mapped(&self, path: PathBuf) -> PathBuf {
        if self.maps.is_empty() {
            return path;
        }
        let named = key(&path.to_string_lossy());
        let full = key(&full_path(&path));
        self.maps
            .iter()
            .find(|(from, _)| {
                let from = key(from);
                from == named || from == full
            })
            .map_or(path, |(_, to)| to.clone())
    }
}

/// A path's text compared as Windows compares names: lower case, `\`.
fn key(path: &str) -> String {
    path.replace('/', "\\").to_lowercase()
}

/// `path` made full as link.exe makes it (`GetFullPathNameW`: `.` and `..`
/// resolved, separators made `\`, repeated ones folded).
#[cfg(windows)]
fn full_path(path: &Path) -> String {
    std::path::absolute(path)
        .unwrap_or_else(|_| path.to_path_buf())
        .to_string_lossy()
        .into_owned()
}

/// `path` made full as link.exe would (elsewhere than Windows: `\` and
/// `/` both separators, `.` and `..` resolved by their names alone).
#[cfg(not(windows))]
fn full_path(path: &Path) -> String {
    let given = path.to_string_lossy().replace('\\', "/");
    let whole = if given.starts_with('/') {
        given
    } else {
        let cwd = std::env::current_dir().unwrap_or_default();
        format!("{}/{given}", cwd.to_string_lossy())
    };
    let mut parts: Vec<&str> = Vec::new();
    for part in whole.split('/') {
        match part {
            "" | "." => {}
            ".." => {
                parts.pop();
            }
            p => parts.push(p),
        }
    }
    format!("/{}", parts.join("/"))
}

/// The file name at the end of `path`, after its last `\` or `/` (a
/// link.exe path's, on any system).
fn file_name_of(path: &str) -> &str {
    path.rsplit(['\\', '/']).next().unwrap_or(path)
}

/// Whether the output at `output` is `/LINKREPROTARGET`'s `target`: its
/// full path is `target`, or ends with it after a separator (letters'
/// case aside): `x.exe`, `out\x.exe` and `C:\b\out\x.exe` name
/// `C:\b\out\x.exe`; `7.exe`, `zzz\x.exe` and `out\..\out\x.exe` don't
/// (link.exe 14.52's, measured).
pub fn is_target(output: &Path, target: &str) -> bool {
    let full = key(&full_path(output));
    let target = key(target);
    full == target || full.ends_with(&format!("\\{target}"))
}

/// How an option's value is treated in `link.rsp`.
enum Kind {
    /// Not in `link.rsp` (the repro's own options; `/LIBPATH`, since
    /// every library is copied).
    Dropped,
    /// A file the link reads: copied, named by the copy.
    Input,
    /// A library (`/DEFAULTLIB`, `/WHOLEARCHIVE`): the one found copied,
    /// named by the copy.
    Library,
    /// A file the link writes: named in the case's directory.
    Output,
    /// As written.
    Kept,
}

fn kind(name: &str, value: Option<&str>) -> Kind {
    let named = value.is_some_and(|v| !v.is_empty());
    match name {
        "linkrepro" | "linkreprotarget" | "linkreprofullpathrsp" | "nolinkrepro" | "libpath" => {
            Kind::Dropped
        }
        "def" | "natvis" | "sourcelink" | "manifestinput" | "stub" if named => Kind::Input,
        // (`@file`; `/BASE:@file,key`.)
        "order" | "base" if value.is_some_and(|v| v.starts_with('@')) => Kind::Input,
        "defaultlib" | "wholearchive" if named => Kind::Library,
        "out" | "pdb" | "map" | "implib" | "ilk" | "manifestfile" | "pdbstripped" if named => {
            Kind::Output
        }
        _ => Kind::Kept,
    }
}

/// An input option's file and what follows it: `/ORDER:@file`'s `file`,
/// `/BASE:@file,key`'s `file` and `,key`.
fn input_file(name: &str, value: &str) -> (String, String) {
    match name {
        "order" => (value[1..].to_owned(), String::new()),
        "base" => {
            let rest = &value[1..];
            match rest.find(',') {
                Some(at) => (rest[..at].to_owned(), rest[at..].to_owned()),
                None => (rest.to_owned(), String::new()),
            }
        }
        _ => (value.to_owned(), String::new()),
    }
}

/// A file a repro case copies: from where (as opened), shown how in its
/// `Copying:` line, under what name.
#[derive(Clone, Debug)]
struct Copy {
    from: PathBuf,
    shown: String,
    name: String,
}

/// The copies, each file once (by its full path), named by its file name;
/// a second file of a name already taken `name.2.ext`, a third
/// `name.3.ext` (link.exe's).
#[derive(Default)]
struct Copies {
    files: Vec<Copy>,
    by_path: std::collections::HashMap<String, usize>,
    names: std::collections::HashSet<String>,
}

impl Copies {
    /// The copy of the file at `from` (shown as `shown`): its name.
    fn add(&mut self, from: &Path, shown: String) -> String {
        let path_key = key(&full_path(from));
        if let Some(&i) = self.by_path.get(&path_key) {
            return self.files[i].name.clone();
        }
        let from_text = from.to_string_lossy();
        let file = match file_name_of(&from_text) {
            "" => "file".to_owned(),
            f => f.to_owned(),
        };
        let mut name = file.clone();
        let mut n = 2;
        while self.names.contains(&name.to_lowercase()) {
            name = match file.rsplit_once('.') {
                Some((stem, ext)) if !stem.is_empty() => format!("{stem}.{n}.{ext}"),
                _ => format!("{file}.{n}"),
            };
            n += 1;
        }
        self.names.insert(name.to_lowercase());
        self.by_path.insert(path_key, self.files.len());
        self.files.push(Copy {
            from: from.to_path_buf(),
            shown,
            name: name.clone(),
        });
        name
    }
}

/// A file as the case names it: in its directory.
fn here(name: &str) -> String {
    format!(".\\{name}")
}

/// What a repro case (or `/LINKREPROFULLPATHRSP`'s file) says, from the
/// command line's words and what the link read.
#[derive(Debug, Default)]
pub struct Case {
    /// `link.rsp`'s lines (each an argument, unquoted).
    pub rsp: Vec<String>,
    /// `/LINKREPROFULLPATHRSP`'s lines.
    pub full_path_rsp: Vec<String>,
    /// The files to copy: from where, shown how, and their names in the
    /// case.
    pub copies: Vec<(PathBuf, String, String)>,
}

/// The case of the link whose command line was `words` and which read
/// `reads`, in order (`with_maps`: `/LINKREPROFULLPATHRSP`'s file lists
/// each type server's `/PDBMAP` too, as link.exe's does when it makes a
/// repro case as well).
pub fn case(words: &[String], reads: &[Read], with_maps: bool) -> Case {
    let mut copies = Copies::default();
    let mut rsp = Vec::new();
    let mut full = Vec::new();
    // (The library a `/DEFAULTLIB` or `/WHOLEARCHIVE` names: the one found
    // for it; else, among the libraries read, the first of its file name.)
    let library = |given: &str| -> Option<PathBuf> {
        let mut file = PathBuf::from(given);
        if file.extension().is_none() {
            file.set_extension("lib");
        }
        let file_text = file.to_string_lossy().into_owned();
        let file_name = file_name_of(&file_text).to_lowercase();
        reads
            .iter()
            .find(|r| match r {
                Read::WholeArchive { given: g, .. } | Read::DefaultLib { given: g, .. } => {
                    g.eq_ignore_ascii_case(given)
                }
                _ => false,
            })
            .or_else(|| {
                reads.iter().find(|r| {
                    !matches!(r, Read::TypeServer { .. })
                        && file_name_of(&r.path().to_string_lossy()).to_lowercase() == file_name
                })
            })
            .map(|r| r.path().to_path_buf())
    };
    // The options, in order: each file one names copied (in this order,
    // before the inputs, as link.exe copies them as it reads its options).
    for word in words {
        let Arg::Option { name, value, .. } = Arg::parse(word) else {
            continue;
        };
        let v = value.as_deref().unwrap_or_default();
        match kind(&name, value.as_deref()) {
            Kind::Dropped => {}
            Kind::Kept => rsp.push(word.clone()),
            Kind::Output => {
                let file = match file_name_of(v) {
                    "" => v.to_owned(),
                    f => f.to_owned(),
                };
                rsp.push(format!("/{name}:{}", here(&file)));
            }
            Kind::Input => {
                let (file, rest) = input_file(&name, v);
                let at = if name == "order" || name == "base" {
                    "@"
                } else {
                    ""
                };
                if Path::new(&file).is_file() {
                    let copy = copies.add(Path::new(&file), file.clone());
                    rsp.push(format!("/{name}:{at}{}{rest}", here(&copy)));
                    // (Without `/BASE`'s key: link.exe's.)
                    full.push(format!("/{name}:{at}{}", full_path(Path::new(&file))));
                } else {
                    rsp.push(word.clone());
                }
            }
            Kind::Library => match library(v) {
                Some(path) => {
                    let copy = copies.add(&path, path.display().to_string());
                    rsp.push(format!("/{name}:{}", here(&copy)));
                    full.push(format!("/{name}:{}", full_path(&path)));
                }
                None => rsp.push(word.clone()),
            },
        }
    }
    // The inputs, in the order read: the command line's, then the
    // `/WHOLEARCHIVE` libraries no input is. (The default libraries are
    // copied, not named: they are found in the case's directory.)
    let mut listed = std::collections::HashSet::new();
    for r in reads {
        if let Read::Input { path } | Read::WholeArchive { path, .. } = r {
            let copy = copies.add(path, path.display().to_string());
            if listed.insert(copy.to_lowercase()) {
                rsp.push(here(&copy));
                full.push(full_path(path));
            }
        }
    }
    // The rest: default libraries, and type servers (each mapped to its
    // copy, as found: an object names its type server by the path it had).
    for r in reads {
        match r {
            Read::DefaultLib { path, .. } => {
                copies.add(path, path.display().to_string());
            }
            Read::TypeServer { path } => {
                // (Shown, and mapped from, in lower case: link.exe's.)
                let from = full_path(path).to_lowercase();
                let copy = copies.add(path, from.clone());
                rsp.push(format!("/pdbmap:{from}={}", here(&copy)));
                if with_maps {
                    full.push(format!("/pdbmap:{from}={from}"));
                }
            }
            _ => {}
        }
    }
    Case {
        rsp,
        full_path_rsp: full,
        copies: copies
            .files
            .into_iter()
            .map(|c| (c.from, c.shown, c.name))
            .collect(),
    }
}

/// A response file as link.exe writes `link.rsp`: UTF-16LE with a
/// byte-order mark, each argument in double quotes on a line of its own,
/// lines ending CR LF.
pub fn response_file(lines: &[String]) -> Vec<u8> {
    let mut text = String::new();
    for l in lines {
        text.push('"');
        text.push_str(l);
        text.push_str("\"\r\n");
    }
    let mut bytes = vec![0xFF, 0xFE];
    for u in text.encode_utf16() {
        bytes.extend_from_slice(&u.to_le_bytes());
    }
    bytes
}

/// `env.setting`: the process's environment, each variable `NAME=value`
/// on a line ending CR LF, in the environment block's order (its hidden
/// `=C:=C:\...` variables too). link.exe writes it in the ANSI code page;
/// this is UTF-8 (the same for ASCII).
pub fn environment() -> Vec<u8> {
    let mut text = String::new();
    for (name, value) in std::env::vars_os() {
        text.push_str(&name.to_string_lossy());
        text.push('=');
        text.push_str(&value.to_string_lossy());
        text.push_str("\r\n");
    }
    text.into_bytes()
}

/// The line link.exe begins a repro case with.
fn creating(dir: &Path) -> String {
    format!(
        "LINK : creating LINK_REPRO test case in dir '{}'",
        dir.display()
    )
}

/// LNK1144: the case's `link.rsp` can't be written.
fn cannot_open(dir: &Path) -> LinkError {
    LinkError {
        code: 1144,
        message: format!(
            "error with LINK_REPRO var; cannot open '{}'",
            full_path(&dir.join("link.rsp"))
        ),
        warning: false,
        source: None,
    }
}

/// A repro case a link makes, as its command line asks (see
/// [`Plan::of`]).
#[derive(Debug)]
pub struct Plan {
    words: Vec<String>,
    /// `/LINKREPRO`'s directory (its target matched).
    dir: Option<PathBuf>,
    /// `/ONFAILREPRO`'s.
    on_fail: Option<PathBuf>,
    /// `/LINKREPROFULLPATHRSP`'s file.
    full_path_rsp: Option<PathBuf>,
    /// The output, for `/ONFAILREPRO`'s directory's name.
    output: Option<PathBuf>,
    reads: Reads,
}

/// What a repro case's making says: lines before the link's messages and
/// after them, and errors.
#[derive(Debug, Default)]
pub struct Said {
    /// Lines as link.exe prints them as it goes (before the link's
    /// diagnostics).
    pub before: Vec<String>,
    /// Lines after them (`/ONFAILREPRO`'s case).
    pub after: Vec<String>,
    /// What went wrong.
    pub diagnostics: Vec<LinkError>,
}

impl Plan {
    /// The repro case `config` asks for, if any (the output, `output`):
    /// `config` set to note what the link reads.
    pub fn of(config: &mut Config, output: Option<&Path>) -> Option<Plan> {
        let dir = config
            .link_repro
            .clone()
            .filter(|_| !config.no_link_repro)
            .filter(|_| match (&config.link_repro_target, output) {
                (None, _) => true,
                (Some(t), Some(o)) => is_target(o, t),
                (Some(_), None) => false,
            });
        let on_fail = config
            .on_fail_repro
            .clone()
            .filter(|_| !config.no_on_fail_repro);
        let full_path_rsp = config.link_repro_full_path_rsp.clone();
        if dir.is_none() && on_fail.is_none() && full_path_rsp.is_none() {
            return None;
        }
        let reads = config.reads.get_or_insert_with(Reads::default).clone();
        Some(Plan {
            words: config.words.clone(),
            dir,
            on_fail,
            full_path_rsp,
            output: output.map(Path::to_path_buf),
            reads,
        })
    }

    /// Before the link: link.exe's first line, and the case's `link.rsp`
    /// opened (LNK1144 if it can't be: the directory must exist).
    pub fn begin(&self) -> Result<Vec<String>, (Vec<String>, LinkError)> {
        let Some(dir) = &self.dir else {
            return Ok(Vec::new());
        };
        let lines = vec![creating(dir)];
        match std::fs::File::create(dir.join("link.rsp")) {
            Ok(_) => Ok(lines),
            Err(_) => Err((lines, cannot_open(dir))),
        }
    }

    /// After the link (`failed`, or not): the case made, and
    /// `/LINKREPROFULLPATHRSP`'s file written.
    pub fn finish(&self, failed: bool) -> Said {
        let mut said = Said::default();
        let reads = self.reads.all();
        let on_fail = self.on_fail.as_ref().filter(|_| failed).map(|d| {
            let stem = self
                .output
                .as_deref()
                .and_then(Path::file_stem)
                .map_or_else(|| "link".to_owned(), |s| s.to_string_lossy().into_owned());
            d.join(stem).join(guid())
        });
        let made = self.dir.is_some() || on_fail.is_some();
        let case = case(&self.words, &reads, made);
        if let Some(dir) = &self.dir {
            said.before.extend(make(dir, &case, &mut said.diagnostics));
        }
        if let Some(dir) = &on_fail {
            // (link.exe links again for it, its command line's words and
            // `/noonfailrepro /nologo`: those are its `link.rsp`'s.)
            let mut words = self.words.clone();
            words.extend(["/noonfailrepro".to_owned(), "/nologo".to_owned()]);
            let again = self::case(&words, &reads, true);
            said.after.push(creating(dir));
            if std::fs::create_dir_all(dir).is_err() {
                said.diagnostics.push(cannot_open(dir));
            } else {
                said.after.extend(make(dir, &again, &mut said.diagnostics));
            }
        }
        if let Some(file) = &self.full_path_rsp
            && let Err(e) = std::fs::write(file, response_file(&case.full_path_rsp))
        {
            said.diagnostics.push(LinkError {
                code: 1104,
                message: format!("cannot open file '{}': {e}", file.display()),
                warning: false,
                source: None,
            });
        }
        said
    }
}

/// Makes `case` in `dir`: its files copied (on every core), `link.rsp`
/// and `env.setting` written. Its `Copying:` lines.
fn make(dir: &Path, case: &Case, diagnostics: &mut Vec<LinkError>) -> Vec<String> {
    let copied = turbonop_par::map_balanced(&case.copies, 1, |(from, _, name)| {
        std::fs::copy(from, dir.join(name)).map(|_| ())
    });
    let mut lines = Vec::new();
    for ((from, shown, _), r) in case.copies.iter().zip(copied) {
        lines.push(format!("Copying: {shown}"));
        if let Err(e) = r {
            diagnostics.push(LinkError {
                code: 0,
                message: format!("cannot copy '{}' to the repro case: {e}", from.display()),
                warning: true,
                source: None,
            });
        }
    }
    if std::fs::write(dir.join("link.rsp"), response_file(&case.rsp)).is_err() {
        diagnostics.push(cannot_open(dir));
    }
    if let Err(e) = std::fs::write(dir.join("env.setting"), environment()) {
        diagnostics.push(LinkError {
            code: 0,
            message: format!("cannot write the repro case's env.setting: {e}"),
            warning: true,
            source: None,
        });
    }
    lines
}

/// A new GUID's text, `{XXXXXXXX-XXXX-XXXX-XXXX-XXXXXXXXXXXX}`, as
/// `/ONFAILREPRO` names a case's directory: from the time and the process.
fn guid() -> String {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let id =
        crate::incremental::stable_id(&[&now.to_le_bytes(), &std::process::id().to_le_bytes()]);
    let h = format!("{id:032X}");
    format!(
        "{{{}-{}-{}-{}-{}}}",
        &h[..8],
        &h[8..12],
        &h[12..16],
        &h[16..20],
        &h[20..]
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_target_is_the_outputs_path_or_its_end() {
        let dir = std::env::current_dir().unwrap();
        let out = dir.join("out7").join("e7.exe");
        for t in ["E7.EXE", r"out7\e7.exe", "out7/e7.exe"] {
            assert!(is_target(&out, t), "{t}");
        }
        assert!(is_target(&out, &out.display().to_string()));
        for t in ["7.exe", r"zzz\e7.exe", r"out7\..\out7\e7.exe", "e7"] {
            assert!(!is_target(&out, t), "{t}");
        }
    }

    #[test]
    fn copies_of_one_name_are_numbered() {
        let mut c = Copies::default();
        assert_eq!(c.add(Path::new("b.obj"), String::new()), "b.obj");
        assert_eq!(c.add(Path::new(r"sub\b.obj"), String::new()), "b.2.obj");
        assert_eq!(c.add(Path::new(r"sub2\B.OBJ"), String::new()), "B.3.OBJ");
        // (The same file again: its copy.)
        assert_eq!(
            c.add(Path::new(r"sub\..\sub\b.obj"), String::new()),
            "b.2.obj"
        );
        assert_eq!(c.add(Path::new(r"x\noext"), String::new()), "noext");
        assert_eq!(c.add(Path::new(r"y\noext"), String::new()), "noext.2");
    }

    #[test]
    fn a_response_file_is_utf16_quoted_lines() {
        let b = response_file(&["/nologo".to_owned(), r".\a.obj".to_owned()]);
        let text: Vec<u8> = "\"/nologo\"\r\n\".\\a.obj\"\r\n"
            .encode_utf16()
            .flat_map(u16::to_le_bytes)
            .collect();
        assert_eq!(b[..2], [0xFF, 0xFE]);
        assert_eq!(b[2..], text[..]);
    }

    #[test]
    fn a_pdbmap_sends_a_server_to_its_copy() {
        let maps = [(r"c:\x\VC140.pdb".to_owned(), PathBuf::from(r".\vc140.pdb"))];
        let l = ServerLookup {
            maps: &maps,
            reads: None,
            pdb: None,
        };
        assert_eq!(
            l.mapped(r"C:\X\vc140.pdb".into()),
            PathBuf::from(r".\vc140.pdb")
        );
        assert_eq!(
            l.mapped("c:/x/vc140.pdb".into()),
            PathBuf::from(r".\vc140.pdb")
        );
        assert_eq!(
            l.mapped(r"c:\y\vc140.pdb".into()),
            PathBuf::from(r"c:\y\vc140.pdb")
        );
    }
}

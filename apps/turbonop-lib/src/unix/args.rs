//! The command lines of GNU `ar` and `ranlib` (measured, C13 to C22, C85,
//! C86) and of `llvm-ar` and `llvm-ranlib` (C23 to C27, C88, following
//! `llvm-ar.cpp`'s `ar_main`, `parseCommandLine`, and `ranlib_main`), and
//! turbonop-lib's own options among them.
//!
//! A parse either gives the command to run, or what the tool prints and
//! the status it exits with ([`Exit`]): help, versions, and usage errors.

use super::texts;

/// Which tool a run stands in for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Flavor {
    /// GNU `ar`.
    GnuAr,
    /// GNU `ranlib`.
    GnuRanlib,
    /// `llvm-ar`.
    LlvmAr,
    /// `llvm-ranlib`.
    LlvmRanlib,
}

impl Flavor {
    /// Whether it is one of LLVM's.
    pub fn is_llvm(self) -> bool {
        matches!(self, Flavor::LlvmAr | Flavor::LlvmRanlib)
    }
}

/// What `llvm-ar`'s binary runs as, by its program name's stem (C2).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LlvmTool {
    /// `dlltool`.
    Dlltool,
    /// `ranlib`.
    Ranlib,
    /// `lib`.
    Lib,
    /// `ar`.
    Ar,
}

/// Whether `stem` names `tool` as `llvm-ar` tells (its last occurrence, in
/// any case, ending the stem or followed by a character that isn't
/// alphanumeric).
fn names(stem: &str, tool: &str) -> bool {
    let lower = stem.to_ascii_lowercase();
    lower.rfind(tool).is_some_and(|i| {
        lower
            .as_bytes()
            .get(i + tool.len())
            .is_none_or(|c| !c.is_ascii_alphanumeric())
    })
}

/// The tool `llvm-ar` runs as under the program name `prog`, if any.
pub fn llvm_tool(prog: &str) -> Option<LlvmTool> {
    let stem = texts::stem(prog);
    [
        ("dlltool", LlvmTool::Dlltool),
        ("ranlib", LlvmTool::Ranlib),
        ("lib", LlvmTool::Lib),
        ("ar", LlvmTool::Ar),
    ]
    .into_iter()
    .find(|(n, _)| names(stem, n))
    .map(|(_, t)| t)
}

/// The personality a program name selects: LLVM's when it says `llvm`
/// (then as `llvm-ar` tells), GNU's otherwise (`ranlib` or `ar`).
pub fn flavor(argv0: &str) -> Option<Flavor> {
    let stem = texts::stem(argv0);
    if stem.to_ascii_lowercase().contains("llvm") {
        return match llvm_tool(argv0)? {
            LlvmTool::Ranlib => Some(Flavor::LlvmRanlib),
            LlvmTool::Ar => Some(Flavor::LlvmAr),
            _ => None,
        };
    }
    if names(stem, "ranlib") {
        Some(Flavor::GnuRanlib)
    } else if names(stem, "ar") {
        Some(Flavor::GnuAr)
    } else {
        None
    }
}

/// turbonop-lib's options, which every `ar` and `ranlib` personality takes:
/// every setting (`crate::settings::Settings::apply`'s names).
const OPTIONS: &[&str] = &[
    "compact",
    "fold",
    "pick",
    "pull",
    "locals",
    "precomp",
    "debug-types",
    "report",
    "threads",
    "diagnose",
    "stats",
    "size-guard",
    "pch",
    "sections",
    "strict",
    "verify",
    "max-members",
    "min-saving",
    "extract-whole",
    "inject-failure",
];

/// Takes turbonop-lib's options out of `words` (before `--`): `--<name>` and
/// `--<name>=<value>` of [`OPTIONS`]' names, as `name[=value]`; and `-j N`
/// and `-jN` as `threads=N`.
pub fn take_turbonop_lib(words: &mut Vec<String>) -> Result<Vec<String>, String> {
    let mut out = Vec::new();
    let mut i = 0;
    let digits = |s: &str| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit());
    while i < words.len() {
        let w = &words[i];
        if w == "--" {
            break;
        }
        if let Some(o) = w.strip_prefix("--") {
            let name = o.split_once('=').map_or(o, |(n, _)| n);
            if OPTIONS.contains(&name) {
                out.push(o.to_string());
                words.remove(i);
                continue;
            }
        } else if w == "-j" {
            match words.get(i + 1) {
                Some(n) if digits(n) => {
                    out.push(format!("threads={n}"));
                    words.drain(i..i + 2);
                    continue;
                }
                _ => return Err("-j needs a number of threads".into()),
            }
        } else if let Some(n) = w.strip_prefix("-j")
            && digits(n)
        {
            out.push(format!("threads={n}"));
            words.remove(i);
            continue;
        }
        i += 1;
    }
    Ok(out)
}

/// What a run prints and returns without doing anything else.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Exit {
    pub stdout: String,
    pub stderr: String,
    pub code: i32,
}

impl Exit {
    fn out(text: String) -> Self {
        Exit {
            stdout: text,
            stderr: String::new(),
            code: 0,
        }
    }

    fn error(text: String, code: i32) -> Self {
        Exit {
            stdout: String::new(),
            stderr: text,
            code,
        }
    }
}

/// An operation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Operation {
    Delete,
    Move,
    Print,
    Quick,
    Replace,
    Table,
    Extract,
    /// `s` alone: write the index.
    Index,
}

impl Operation {
    fn of(c: char) -> Option<Operation> {
        Some(match c {
            'd' => Operation::Delete,
            'm' => Operation::Move,
            'p' => Operation::Print,
            'q' => Operation::Quick,
            'r' => Operation::Replace,
            't' => Operation::Table,
            'x' => Operation::Extract,
            _ => return None,
        })
    }
}

/// Where `a`, `b`, and `i` put members.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Place {
    After,
    Before,
}

/// What a command asks for, in either family.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Command {
    pub op: Operation,
    /// `s` given (with or without another operation).
    pub s: bool,
    /// The index: `s` or `S`, the last given (`None`: neither).
    pub index: Option<bool>,
    /// `D` or `U`, the last given.
    pub deterministic: Option<bool>,
    pub place: Option<Place>,
    pub relpos: Option<String>,
    pub count: Option<u64>,
    pub create: bool,
    pub truncate: bool,
    pub original_dates: bool,
    pub offsets: bool,
    pub full_path: bool,
    pub thin: bool,
    pub update: bool,
    pub verbose: bool,
    /// `L` (`llvm-ar`).
    pub add_library: bool,
    /// `l TEXT`, `--record-libdeps TEXT` (GNU).
    pub libdeps: Option<String>,
    pub archive: String,
    pub members: Vec<String>,
    pub output: Option<String>,
    /// `--target` (GNU).
    pub target: Option<String>,
    /// `--format` (LLVM).
    pub format: Format,
}

impl Command {
    /// `s` on `archive`.
    pub fn index(archive: &str, deterministic: bool) -> Command {
        Command {
            op: Operation::Index,
            s: true,
            index: Some(true),
            deterministic: Some(deterministic),
            place: None,
            relpos: None,
            count: None,
            create: false,
            truncate: false,
            original_dates: false,
            offsets: false,
            full_path: false,
            thin: false,
            update: false,
            verbose: false,
            add_library: false,
            libdeps: None,
            archive: archive.to_string(),
            members: Vec::new(),
            output: None,
            target: None,
            format: Format::Default,
        }
    }

    /// Deterministic mode (`D`, the default).
    pub fn is_deterministic(&self) -> bool {
        self.deterministic.unwrap_or(true)
    }

    /// Whether to write an index.
    pub fn writes_index(&self) -> bool {
        self.index.unwrap_or(true)
    }
}

/// `--format`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum Format {
    #[default]
    Default,
    Gnu,
    Darwin,
    Bsd,
    BigArchive,
    Coff,
    Zos,
}

/// What parsing gives.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Parsed {
    /// Run the command.
    Run(Box<Command>),
    /// Print this warning (on standard error), then run the command (GNU
    /// `ar`'s `u` warnings).
    Warned(String, Box<Command>),
    /// Read an MRI script on standard input (`llvm-ar`: `--thin` and
    /// `--format` given, which matter to it).
    Mri { thin: bool },
    /// Print this and exit.
    Exit(Exit),
}

/// GNU `ar`'s long options: name, and whether it takes a value.
const GNU_LONG: &[(&str, bool)] = &[
    ("help", false),
    ("version", false),
    ("plugin", true),
    ("target", true),
    ("output", true),
    ("record-libdeps", true),
    ("thin", false),
];

/// A long option matched as `getopt_long` matches them: an exact name, or
/// one name the text abbreviates.
fn long_option<'a>(text: &str, table: &'a [(&'a str, bool)]) -> Result<(&'a str, bool), String> {
    if let Some(&o) = table.iter().find(|(n, _)| *n == text) {
        return Ok(o);
    }
    let found: Vec<&(&str, bool)> = table.iter().filter(|(n, _)| n.starts_with(text)).collect();
    match found.as_slice() {
        [] => Err(String::new()),
        [o] => Ok(**o),
        _ => {
            let names: Vec<String> = found.iter().map(|(n, _)| format!("--{n}")).collect();
            Err(format!(
                "ambiguous option --{text}: could be {}",
                names.join(", ")
            ))
        }
    }
}

/// The state of a GNU `ar` parse.
#[derive(Default)]
struct GnuState {
    op: Option<Operation>,
    s: bool,
    index: Option<bool>,
    deterministic: Option<bool>,
    place: Option<Place>,
    count: bool,
    create: bool,
    truncate: bool,
    original_dates: bool,
    offsets: bool,
    full_path: bool,
    thin: bool,
    update: bool,
    verbose: bool,
    mri: bool,
    letters: bool,
    libdeps: Option<String>,
    output: Option<String>,
    target: Option<String>,
}

/// Why a GNU letter stops the parse.
enum Stop {
    Version,
    Help,
    Invalid(char),
    TwoOperations,
}

impl GnuState {
    /// One key letter (from a bundle, or a dash option).
    fn letter(&mut self, c: char, dash: bool) -> Result<(), Stop> {
        if let Some(op) = Operation::of(c) {
            // (Measured: `t -t` too.)
            if self.op.is_some() {
                return Err(Stop::TwoOperations);
            }
            self.op = Some(op);
            self.letters = true;
            return Ok(());
        }
        match c {
            's' => {
                self.s = true;
                self.index = Some(true);
            }
            'S' => self.index = Some(false),
            'a' => self.place = Some(Place::After),
            'b' | 'i' => self.place = Some(Place::Before),
            'c' => self.create = true,
            'D' => self.deterministic = Some(true),
            'U' => self.deterministic = Some(false),
            'f' => self.truncate = true,
            'M' => self.mri = true,
            'N' => self.count = true,
            'o' => self.original_dates = true,
            'O' => self.offsets = true,
            'P' => self.full_path = true,
            'T' => self.thin = true,
            'u' => self.update = true,
            'v' => self.verbose = true,
            'l' => {}
            'V' => return Err(Stop::Version),
            'h' if dash => return Err(Stop::Help),
            _ => return Err(Stop::Invalid(c)),
        }
        self.letters = true;
        Ok(())
    }
}

/// C's `atoi`: leading blanks, a sign, then digits (none: 0).
fn atoi(s: &str) -> i64 {
    let t = s.trim_start_matches([' ', '\t', '\n', '\r', '\x0b', '\x0c']);
    let (neg, t) = match t.as_bytes().first() {
        Some(b'-') => (true, &t[1..]),
        Some(b'+') => (false, &t[1..]),
        _ => (false, t),
    };
    let mut n: i64 = 0;
    for b in t.bytes().take_while(u8::is_ascii_digit) {
        n = n.saturating_mul(10).saturating_add(i64::from(b - b'0'));
    }
    if neg { -n } else { n }
}

/// Parses GNU `ar`'s arguments (after `@file`s), `prog` its name, with
/// `POSIXLY_CORRECT` set or not.
pub fn gnu_ar(prog: &str, args: &[String], posixly_correct: bool) -> Parsed {
    let usage = || texts::gnu_ar_usage(prog);
    let invalid = |c: char| {
        Parsed::Exit(Exit::error(
            format!("{prog}: error: unknown option {c}\n{}", usage()),
            1,
        ))
    };
    let stop = |s: Stop| -> Parsed {
        match s {
            Stop::Version => Parsed::Exit(Exit::out(texts::version("ar"))),
            Stop::Help => Parsed::Exit(Exit::out(usage() + texts::REPORT_BUGS)),
            Stop::Invalid(c) => invalid(c),
            Stop::TwoOperations => Parsed::Exit(Exit::error(
                format!("{prog}: error: only one operation may be specified\n"),
                1,
            )),
        }
    };
    if args.is_empty() {
        return Parsed::Exit(Exit::error(usage(), 1));
    }
    let mut st = GnuState::default();
    let mut rest: &[String] = args;
    // The argument before the next one, as GNU `ar` names it when that one
    // is a key with a bad letter (measured: a dash-less key's letters are
    // each an option of their own, `vc` being `-v -c`).
    let mut before = prog.to_string();
    // A first argument without a dash is the key, and its `l` takes the
    // next argument as it is.
    if let Some(first) = args.first()
        && !first.starts_with('-')
    {
        rest = &args[1..];
        let mut libdeps = false;
        for c in first.chars() {
            if c == '-' {
                continue;
            }
            before = format!("-{c}");
            if c == 'l' {
                libdeps = true;
            }
            if let Err(s) = st.letter(c, false) {
                return stop(s);
            }
        }
        if libdeps && let Some((text, r)) = rest.split_first() {
            st.libdeps = Some(text.clone());
            rest = r;
        }
    }
    // getopt: options anywhere (but with POSIXLY_CORRECT), `--` ends them.
    let mut positional: Vec<(String, String)> = Vec::new();
    let mut i = 0;
    let rest_after = |positional: &mut Vec<(String, String)>, from: &[String], before: &str| {
        let mut b = before.to_string();
        for a in from {
            positional.push((a.clone(), std::mem::replace(&mut b, a.clone())));
        }
    };
    while i < rest.len() {
        let a = &rest[i];
        i += 1;
        if a == "--" {
            rest_after(&mut positional, &rest[i..], a);
            break;
        }
        if !a.starts_with('-') || a == "-" {
            positional.push((a.clone(), std::mem::replace(&mut before, a.clone())));
            if posixly_correct {
                rest_after(&mut positional, &rest[i..], a);
                break;
            }
            continue;
        }
        before.clone_from(a);
        if let Some(long) = a.strip_prefix("--") {
            let (name, value) = match long.split_once('=') {
                Some((n, v)) => (n, Some(v.to_string())),
                None => (long, None),
            };
            let (name, takes) = match long_option(name, GNU_LONG) {
                Ok(o) => o,
                Err(e) => {
                    let text = if e.is_empty() {
                        format!("unknown option {a}")
                    } else {
                        e
                    };
                    return Parsed::Exit(Exit::error(
                        format!("{prog}: error: {text}\n{}", usage()),
                        1,
                    ));
                }
            };
            let value = if takes {
                match value {
                    Some(v) => Some(v),
                    None if i < rest.len() => {
                        i += 1;
                        Some(rest[i - 1].clone())
                    }
                    None => {
                        return Parsed::Exit(Exit::error(
                            format!("{prog}: error: --{name} requires an argument\n{}", usage()),
                            1,
                        ));
                    }
                }
            } else if value.is_some() {
                return Parsed::Exit(Exit::error(
                    format!("{prog}: error: --{name} takes no value\n{}", usage()),
                    1,
                ));
            } else {
                None
            };
            match name {
                "help" => return stop(Stop::Help),
                "version" => return stop(Stop::Version),
                "thin" => st.thin = true,
                "plugin" => {}
                "target" => st.target = value,
                "output" => st.output = value,
                "record-libdeps" => st.libdeps = value,
                _ => {}
            }
            continue;
        }
        // A group of letters; `l` takes the rest, or the next argument.
        let letters: Vec<char> = a[1..].chars().collect();
        let mut k = 0;
        while k < letters.len() {
            let c = letters[k];
            k += 1;
            if c == 'l' {
                let text: String = letters[k..].iter().collect();
                if !text.is_empty() {
                    st.libdeps = Some(text);
                } else if i < rest.len() {
                    st.libdeps = Some(rest[i].clone());
                    i += 1;
                } else {
                    return Parsed::Exit(Exit::error(
                        format!("{prog}: error: expected text for 'l' modifier\n{}", usage()),
                        1,
                    ));
                }
                st.letters = true;
                break;
            }
            if let Err(s) = st.letter(c, true) {
                return stop(s);
            }
        }
    }
    if st.mri {
        return Parsed::Mri { thin: false };
    }
    // Without an operation yet, the next arguments are the key.
    let mut positional = positional.into_iter().peekable();
    while st.op.is_none() && !st.s {
        let Some((key, before)) = positional.next() else {
            break;
        };
        for c in key.chars() {
            if c == '-' {
                continue;
            }
            match st.letter(c, false) {
                Err(Stop::Invalid(c)) => {
                    return Parsed::Exit(Exit::error(
                        format!("{before}: error: unknown option {c}\n{}", usage()),
                        1,
                    ));
                }
                Err(s) => return stop(s),
                Ok(()) => {}
            }
        }
        if st.mri {
            return Parsed::Mri { thin: false };
        }
    }
    let mut positional: Vec<String> = positional.map(|(p, _)| p).collect();
    let op = match st.op {
        Some(op) => op,
        None if st.s => Operation::Index,
        None => {
            if positional.is_empty() {
                return Parsed::Exit(Exit::error(usage(), 1));
            }
            return Parsed::Exit(Exit::error(
                format!(
                    "{prog}: error: you must specify at least one of the operations\n{}",
                    usage()
                ),
                1,
            ));
        }
    };
    let op_is = |ops: &[Operation]| {
        ops.contains(&op) || (op == Operation::Quick && st.s && ops.contains(&Operation::Replace))
    };
    if st.update && !op_is(&[Operation::Replace]) {
        return Parsed::Exit(Exit::error(
            format!("{prog}: error: the 'u' modifier is only applicable to the 'r' operation\n"),
            1,
        ));
    }
    if st.count && !matches!(op, Operation::Extract | Operation::Delete) {
        return Parsed::Exit(Exit::error(
            format!(
                "{prog}: error: the 'N' modifier can only be specified with the 'x' or 'd' operations\n"
            ),
            1,
        ));
    }
    let mut take = || (!positional.is_empty()).then(|| positional.remove(0));
    let relpos = if st.place.is_some() {
        match take() {
            Some(r) => Some(r),
            None => return Parsed::Exit(Exit::error(usage(), 1)),
        }
    } else {
        None
    };
    let count = if st.count {
        let Some(c) = take() else {
            return Parsed::Exit(Exit::error(usage(), 1));
        };
        let n = atoi(&c);
        if n <= 0 {
            return Parsed::Exit(Exit::error(
                format!("{prog}: error: value for [count] must be positive\n"),
                1,
            ));
        }
        Some(n.unsigned_abs())
    } else {
        None
    };
    let Some(archive) = take() else {
        return Parsed::Exit(Exit::error(usage(), 1));
    };
    let mut warning = String::new();
    if st.update && op_is(&[Operation::Replace]) {
        match st.deterministic {
            None => {
                warning = format!(
                    "{prog}: warning: the 'u' modifier has no effect with 'D', the default (see 'U')\n"
                );
            }
            Some(true) => {
                warning = format!(
                    "{prog}: warning: the 'u' modifier has no effect with 'D': every file replaces its member\n"
                );
            }
            Some(false) => {}
        }
    }
    let command = Command {
        op,
        s: st.s,
        index: st.index,
        deterministic: st.deterministic,
        place: st.place,
        relpos,
        count,
        create: st.create,
        truncate: st.truncate,
        original_dates: st.original_dates,
        offsets: st.offsets,
        full_path: st.full_path,
        thin: st.thin,
        update: st.update && st.deterministic == Some(false),
        verbose: st.verbose,
        add_library: false,
        libdeps: st.libdeps,
        archive,
        members: positional,
        output: st.output,
        target: st.target,
        format: Format::Default,
    };
    if warning.is_empty() {
        Parsed::Run(Box::new(command))
    } else {
        Parsed::Warned(warning, Box::new(command))
    }
}

/// GNU `ranlib`'s command.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GnuRanlib {
    pub deterministic: bool,
    /// `-t`.
    pub touch: bool,
    pub archives: Vec<String>,
    /// What invalid options printed (and were otherwise ignored).
    pub stderr: String,
}

/// Parses GNU `ranlib`'s arguments (after `@file`s): its command, or what
/// it prints and exits with.
pub fn gnu_ranlib(prog: &str, args: &[String], posixly_correct: bool) -> Result<GnuRanlib, Exit> {
    let usage = || texts::gnu_ranlib_usage(prog);
    let mut c = GnuRanlib {
        deterministic: true,
        touch: false,
        archives: Vec::new(),
        stderr: String::new(),
    };
    let table: &[(&str, bool)] = &[("help", false), ("version", false), ("plugin", true)];
    let mut i = 0;
    while i < args.len() {
        let a = &args[i];
        i += 1;
        if a == "--" {
            c.archives.extend(args[i..].iter().cloned());
            break;
        }
        if !a.starts_with('-') || a == "-" {
            c.archives.push(a.clone());
            if posixly_correct {
                c.archives.extend(args[i..].iter().cloned());
                break;
            }
            continue;
        }
        if let Some(long) = a.strip_prefix("--") {
            let (name, value) = match long.split_once('=') {
                Some((n, v)) => (n, Some(v)),
                None => (long, None),
            };
            match long_option(name, table) {
                Ok(("help", _)) => {
                    return Err(Exit::out(usage() + texts::REPORT_BUGS));
                }
                Ok(("version", _)) => return Err(Exit::out(texts::version("ranlib"))),
                Ok((_, _)) => {
                    if value.is_none() {
                        if i < args.len() {
                            i += 1;
                        } else {
                            c.stderr.push_str(&format!(
                                "{prog}: warning: --plugin requires an argument\n"
                            ));
                        }
                    }
                }
                Err(e) => {
                    let text = if e.is_empty() {
                        format!("unknown option {a}")
                    } else {
                        e
                    };
                    c.stderr.push_str(&format!("{prog}: warning: {text}\n"));
                }
            }
            continue;
        }
        for ch in a[1..].chars() {
            match ch {
                'D' => c.deterministic = true,
                'U' => c.deterministic = false,
                't' => c.touch = true,
                'h' | 'H' => return Err(Exit::out(usage() + texts::REPORT_BUGS)),
                'v' | 'V' => return Err(Exit::out(texts::version("ranlib"))),
                _ => c
                    .stderr
                    .push_str(&format!("{prog}: warning: unknown option {ch}\n")),
            }
        }
    }
    if c.archives.is_empty() {
        let mut e = Exit::error(usage(), 1);
        e.stderr = format!("{}{}", c.stderr, e.stderr);
        return Err(e);
    }
    Ok(c)
}

/// `llvm-ar`'s usage error: the message on standard error, the help on
/// standard output (C12).
fn bad_usage(prog: &str, message: &str) -> Exit {
    Exit {
        stdout: texts::llvm_help(texts::stem(prog)),
        stderr: format!("{prog}: error: {message}\n"),
        code: 1,
    }
}

/// `llvm-ar`'s other errors (`fail`).
pub fn llvm_fail(prog: &str, message: &str) -> Exit {
    Exit::error(format!("{prog}: error: {message}\n"), 1)
}

/// `matchFlagWithArg`: `--name=value` or `--name value` (also without the
/// dashes); `None` if `args[*i]` isn't it. Its value missing is an error.
fn flag_value(
    name: &str,
    args: &[String],
    i: &mut usize,
    prog: &str,
) -> Result<Option<String>, Exit> {
    let a = &args[*i];
    let a = a.strip_prefix("--").unwrap_or(a);
    if a == name {
        *i += 1;
        return match args.get(*i) {
            Some(v) => Ok(Some(v.clone())),
            None => Err(llvm_fail(prog, &format!("{name} requires an argument"))),
        };
    }
    if let Some(v) = a.strip_prefix(name).and_then(|r| r.strip_prefix('=')) {
        return Ok(Some(v.to_string()));
    }
    Ok(None)
}

/// `getRspQuoting`: the response files' quoting, from the whole command
/// line before expansion (`argv` with the program's name).
pub fn llvm_response_file_quoting(
    prog: &str,
    args: &[String],
) -> Result<super::response_files::Quoting, Exit> {
    let mut q = if cfg!(windows) {
        super::response_files::Quoting::Windows
    } else {
        super::response_files::Quoting::Posix
    };
    let mut i = 0;
    while i < args.len() {
        if let Some(v) = flag_value("rsp-quoting", args, &mut i, prog)? {
            q = match v.as_str() {
                "posix" => super::response_files::Quoting::Posix,
                "windows" => super::response_files::Quoting::Windows,
                _ => {
                    return Err(llvm_fail(
                        prog,
                        &format!("Invalid response file quoting style {v}"),
                    ));
                }
            };
        }
        i += 1;
    }
    Ok(q)
}

/// Parses `llvm-ar`'s arguments (after `@file`s): `ar_main`'s loop, then
/// `parseCommandLine`.
pub fn llvm_ar(prog: &str, args: &[String]) -> Parsed {
    let mut positional: Vec<String> = Vec::new();
    let mut options = String::new();
    let mut mri = false;
    let mut thin = false;
    let mut format = Format::Default;
    let mut output: Option<String> = None;
    let mut i = 0;
    while i < args.len() {
        let a = &args[i];
        if a == "--help" || a == "-h" {
            return Parsed::Exit(Exit::out(texts::llvm_help(texts::stem(prog))));
        }
        if a == "--version" {
            return Parsed::Exit(Exit::out(texts::version("llvm-ar")));
        }
        if a == "--" {
            positional.extend(args[i + 1..].iter().cloned());
            break;
        }
        if !a.starts_with('-') {
            if options.is_empty() {
                options.push_str(a);
            } else {
                positional.push(a.clone());
            }
            i += 1;
            continue;
        }
        if a == "-M" {
            mri = true;
            i += 1;
            continue;
        }
        if a == "--thin" {
            thin = true;
            i += 1;
            continue;
        }
        match flag_value("format", args, &mut i, prog) {
            Err(e) => return Parsed::Exit(e),
            Ok(Some(v)) => {
                format = match v.as_str() {
                    "default" => Format::Default,
                    "gnu" => Format::Gnu,
                    "darwin" => Format::Darwin,
                    "bsd" => Format::Bsd,
                    "bigarchive" => Format::BigArchive,
                    "coff" => Format::Coff,
                    "zos" => Format::Zos,
                    _ => return Parsed::Exit(llvm_fail(prog, &format!("Invalid format {v}"))),
                };
                i += 1;
                continue;
            }
            Ok(None) => {}
        }
        match flag_value("output", args, &mut i, prog) {
            Err(e) => return Parsed::Exit(e),
            Ok(Some(v)) => {
                output = Some(v);
                i += 1;
                continue;
            }
            Ok(None) => {}
        }
        let mut matched = false;
        for name in ["plugin", "rsp-quoting"] {
            match flag_value(name, args, &mut i, prog) {
                Err(e) => return Parsed::Exit(e),
                Ok(Some(_)) => {
                    matched = true;
                    break;
                }
                Ok(None) => {}
            }
        }
        if matched {
            i += 1;
            continue;
        }
        if a.starts_with("-X") {
            return Parsed::Exit(llvm_fail(
                prog,
                &format!("{a} option not supported on non AIX OS"),
            ));
        }
        options.push_str(&a[1..]);
        i += 1;
    }
    if mri {
        if !positional.is_empty() || !options.is_empty() {
            return Parsed::Exit(bad_usage(prog, "cannot mix -M and other options"));
        }
        return Parsed::Mri { thin };
    }
    let mut ops = 0;
    let mut op = Operation::Table;
    let mut places = 0;
    let mut c = Command {
        op,
        s: false,
        index: None,
        deterministic: None,
        place: None,
        relpos: None,
        count: None,
        create: false,
        truncate: false,
        original_dates: false,
        offsets: false,
        full_path: false,
        thin,
        update: false,
        verbose: false,
        add_library: false,
        libdeps: None,
        archive: String::new(),
        members: Vec::new(),
        output: output.clone(),
        target: None,
        format,
    };
    let relpos = |positional: &mut Vec<String>| -> Result<String, Exit> {
        if positional.is_empty() {
            return Err(llvm_fail(
                prog,
                "expected [relpos] for 'a', 'b', or 'i' modifier",
            ));
        }
        Ok(positional.remove(0))
    };
    for ch in options.chars() {
        if let Some(o) = Operation::of(ch) {
            ops += 1;
            op = o;
            continue;
        }
        match ch {
            'c' => c.create = true,
            'l' => {}
            'o' => c.original_dates = true,
            'O' => c.offsets = true,
            'P' => c.full_path = true,
            's' => {
                c.index = Some(true);
                c.s = true;
            }
            'S' => c.index = Some(false),
            'u' => c.update = true,
            'v' => c.verbose = true,
            'a' | 'b' | 'i' => {
                match relpos(&mut positional) {
                    Ok(r) => c.relpos = Some(r),
                    Err(e) => return Parsed::Exit(e),
                }
                c.place = Some(if ch == 'a' {
                    Place::After
                } else {
                    Place::Before
                });
                places += 1;
            }
            'D' => c.deterministic = Some(true),
            'U' => c.deterministic = Some(false),
            'N' => {
                if positional.is_empty() {
                    return Parsed::Exit(bad_usage(prog, "expected [count] for 'N' modifier"));
                }
                let v = positional.remove(0);
                let n: Option<i64> = (!v.is_empty() && v.bytes().all(|b| b.is_ascii_digit()))
                    .then(|| v.parse().ok())
                    .flatten();
                let Some(n) = n else {
                    return Parsed::Exit(bad_usage(
                        prog,
                        &format!("value for [count] must be numeric, got: {v}"),
                    ));
                };
                if n < 1 {
                    return Parsed::Exit(bad_usage(
                        prog,
                        &format!("value for [count] must be positive, got: {v}"),
                    ));
                }
                c.count = Some(n.unsigned_abs());
            }
            'T' => c.thin = true,
            'L' => c.add_library = true,
            'V' => return Parsed::Exit(Exit::out(texts::version("llvm-ar"))),
            'h' => return Parsed::Exit(Exit::out(texts::llvm_help(texts::stem(prog)))),
            _ => return Parsed::Exit(bad_usage(prog, &format!("unknown option {ch}"))),
        }
    }
    if c.thin {
        c.full_path = true;
    }
    if positional.is_empty() {
        return Parsed::Exit(bad_usage(prog, "an archive name must be specified"));
    }
    c.archive = positional.remove(0);
    c.members = positional;
    if ops == 0 && c.s {
        ops = 1;
        op = Operation::Index;
        if !c.members.is_empty() {
            return Parsed::Exit(bad_usage(
                prog,
                "the 's' operation takes only an archive as argument",
            ));
        }
    }
    c.op = op;
    let checks: [(bool, &str); 8] = [
        (ops == 0, "you must specify at least one of the operations"),
        (ops > 1, "only one operation may be specified"),
        (
            places > 1,
            "you may only specify one of 'a', 'b', and 'i' modifiers",
        ),
        (
            c.place.is_some() && !matches!(op, Operation::Move | Operation::Replace),
            "the 'a', 'b' and 'i' modifiers can only be specified with the 'm' or 'r' operations",
        ),
        (
            c.count.is_some() && !matches!(op, Operation::Extract | Operation::Delete),
            "the 'N' modifier can only be specified with the 'x' or 'd' operations",
        ),
        (
            c.original_dates && op != Operation::Extract,
            "the 'o' modifier is only applicable to the 'x' operation",
        ),
        (
            c.update && op != Operation::Replace,
            "the 'u' modifier is only applicable to the 'r' operation",
        ),
        (
            c.add_library && op != Operation::Quick,
            "the 'L' modifier is only applicable to the 'q' operation",
        ),
    ];
    if let Some((_, m)) = checks.iter().find(|(bad, _)| *bad) {
        return Parsed::Exit(bad_usage(prog, m));
    }
    if output.is_some() && op != Operation::Extract {
        return Parsed::Exit(bad_usage(
            prog,
            "--output is only applicable to the 'x' operation",
        ));
    }
    Parsed::Run(Box::new(c))
}

/// `llvm-ranlib`'s command: deterministic or not, and the archives.
pub fn llvm_ranlib(prog: &str, args: &[String]) -> Result<(bool, Vec<String>), Exit> {
    let mut deterministic = true;
    let mut archives = Vec::new();
    for a in args {
        if a == "--help" || a == "-h" {
            return Err(Exit::out(texts::llvm_help(texts::stem(prog))));
        }
        if a == "--version" {
            return Err(Exit::out(texts::version("llvm-ranlib")));
        }
        let Some(mut rest) = a.strip_prefix('-') else {
            archives.push(a.clone());
            continue;
        };
        while let Some(c) = rest.chars().next() {
            match c {
                'D' => deterministic = true,
                'U' => deterministic = false,
                'h' => return Err(Exit::out(texts::llvm_help(texts::stem(prog)))),
                'V' => return Err(Exit::out(texts::version("llvm-ranlib"))),
                'X' => {
                    return Err(llvm_fail(
                        prog,
                        &format!("-{rest} option not supported on non AIX OS"),
                    ));
                }
                _ => return Err(llvm_fail(prog, &format!("Invalid option: '-{rest}'"))),
            }
            rest = &rest[c.len_utf8()..];
        }
    }
    Ok((deterministic, archives))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn w(s: &[&str]) -> Vec<String> {
        s.iter().map(|x| (*x).to_string()).collect()
    }

    #[test]
    fn personalities() {
        assert_eq!(flavor("ar"), Some(Flavor::GnuAr));
        assert_eq!(
            flavor("/usr/bin/x86_64-linux-gnu-ranlib"),
            Some(Flavor::GnuRanlib)
        );
        assert_eq!(flavor("llvm-ar"), Some(Flavor::LlvmAr));
        assert_eq!(flavor("/x/y/llvm-ranlib.exe"), Some(Flavor::LlvmRanlib));
        assert_eq!(llvm_tool("arm-none-eabi-ranlib-7"), Some(LlvmTool::Ranlib));
        assert_eq!(llvm_tool("my-AR"), Some(LlvmTool::Ar));
        assert_eq!(llvm_tool("arx"), None);
        assert_eq!(llvm_tool("frob"), None);
        assert_eq!(llvm_tool("Lib.exe"), Some(LlvmTool::Lib));
    }

    #[test]
    fn turbonop_lib_options() {
        let mut v = w(&[
            "rc",
            "--fold=identical",
            "x.a",
            "-j",
            "4",
            "-j2",
            "--thin",
            r"--pch=C:\My Dir\p,1.lib",
            "--sections=.MyInit$*:initializers",
            "--",
            "--stats",
        ]);
        assert_eq!(
            take_turbonop_lib(&mut v).unwrap(),
            [
                "fold=identical",
                "threads=4",
                "threads=2",
                r"pch=C:\My Dir\p,1.lib",
                "sections=.MyInit$*:initializers"
            ]
        );
        assert_eq!(v, ["rc", "x.a", "--thin", "--", "--stats"]);
        assert_eq!(
            take_turbonop_lib(&mut w(&["-j"])).unwrap_err(),
            "-j needs a number of threads"
        );
    }

    fn run(p: Parsed) -> Command {
        match p {
            Parsed::Run(c) | Parsed::Warned(_, c) => *c,
            p => panic!("{p:?}"),
        }
    }

    #[test]
    fn gnu_parsing() {
        let c = run(gnu_ar("ar", &w(&["t", "t.a", "-v"]), false));
        assert!(c.verbose && c.archive == "t.a" && c.members.is_empty());
        let c = run(gnu_ar("ar", &w(&["t", "t.a", "-v"]), true));
        assert_eq!(c.members, ["-v"]);
        let c = run(gnu_ar("ar", &w(&["-t", "x", "t.a"]), false));
        assert_eq!((c.archive.as_str(), c.members.len()), ("x", 1));
        let c = run(gnu_ar("ar", &w(&["--", "t", "t.a"]), false));
        assert_eq!(c.archive, "t.a");
        let c = run(gnu_ar("ar", &w(&["rcl", "-lfoo -L/x", "l.a", "a"]), false));
        assert_eq!(c.libdeps.as_deref(), Some("-lfoo -L/x"));
        let c = run(gnu_ar("ar", &w(&["ta", "t.a", "a"]), false));
        assert_eq!(
            (c.relpos.as_deref(), c.archive.as_str()),
            (Some("t.a"), "a")
        );
        let Parsed::Exit(e) = gnu_ar("ar", &w(&["", "t.a"]), false) else {
            panic!()
        };
        assert!(
            e.stderr
                .starts_with("ar: error: unknown option .\nUsage: ar ")
        );
        let Parsed::Exit(e) = gnu_ar("ar", &w(&["rq", "t.a"]), false) else {
            panic!()
        };
        assert_eq!(e.stderr, "ar: error: only one operation may be specified\n");
        assert_eq!(
            run(gnu_ar("ar", &w(&["xN", "1x", "t.a", "a"]), false)).count,
            Some(1)
        );
        let Parsed::Exit(e) = gnu_ar("ar", &w(&["-X32_64", "t", "t.a"]), false) else {
            panic!()
        };
        assert!(e.stderr.starts_with("ar: error: unknown option X\n"));
        assert!(matches!(
            gnu_ar("ar", &w(&["-M", "x.a", "-v"]), false),
            Parsed::Mri { .. }
        ));
        let Parsed::Exit(e) = gnu_ar("ar", &w(&["--plu=x", "--format=gnu", "t", "t.a"]), false)
        else {
            panic!()
        };
        assert!(
            e.stderr
                .starts_with("ar: error: unknown option --format=gnu\n")
        );
        let r = gnu_ranlib("ranlib", &w(&["-X32_64", "a.a"]), false).unwrap();
        assert_eq!(r.stderr.lines().count(), 6);
        assert!(r.stderr.starts_with("ranlib: warning: unknown option X\n"));
        assert_eq!(r.archives, ["a.a"]);
        // GNU's diagnostics in turbonop-lib's (`llvm-ar`'s) words.
        let err = |args: &[&str]| match gnu_ar("ar", &w(args), false) {
            Parsed::Exit(e) => e.stderr,
            Parsed::Warned(w, _) => w,
            p => panic!("{p:?}"),
        };
        let usage = texts::gnu_ar_usage("ar");
        assert_eq!(
            err(&["--t", "t.a"]),
            format!("ar: error: ambiguous option --t: could be --target, --thin\n{usage}")
        );
        assert_eq!(
            err(&["--thin=x", "t", "t.a"]),
            format!("ar: error: --thin takes no value\n{usage}")
        );
        assert_eq!(
            err(&["t", "t.a", "--plugin"]),
            format!("ar: error: --plugin requires an argument\n{usage}")
        );
        assert_eq!(
            err(&["-l"]),
            format!("ar: error: expected text for 'l' modifier\n{usage}")
        );
        assert_eq!(
            err(&["v", "t.a"]),
            format!("-v: error: unknown option .\n{usage}")
        );
        assert_eq!(
            err(&["--bogus", "t", "t.a"]),
            format!("ar: error: unknown option --bogus\n{usage}")
        );
        assert_eq!(
            err(&["qu", "t.a", "a"]),
            "ar: error: the 'u' modifier is only applicable to the 'r' operation\n"
        );
        assert_eq!(
            err(&["tN", "1", "t.a", "a"]),
            "ar: error: the 'N' modifier can only be specified with the 'x' or 'd' operations\n"
        );
        assert_eq!(
            err(&["xN", "0", "t.a", "a"]),
            "ar: error: value for [count] must be positive\n"
        );
        assert_eq!(
            err(&["ru", "t.a", "a"]),
            "ar: warning: the 'u' modifier has no effect with 'D', the default (see 'U')\n"
        );
        assert_eq!(
            err(&["ruD", "t.a", "a"]),
            "ar: warning: the 'u' modifier has no effect with 'D': every file replaces its member\n"
        );
        let r = gnu_ranlib("ranlib", &w(&["--bogus", "--plugin"]), false).unwrap_err();
        assert!(r.stderr.starts_with(
            "ranlib: warning: unknown option --bogus\nranlib: warning: --plugin requires an argument\nUsage: ranlib "
        ));
    }

    #[test]
    fn llvm_parsing() {
        let c = run(llvm_ar("llvm-ar", &w(&["t", "t.a", "-v"])));
        assert!(c.verbose && c.archive == "t.a");
        let Parsed::Exit(e) = llvm_ar("llvm-ar", &w(&["tv-", "t.a"])) else {
            panic!()
        };
        assert_eq!(e.stderr, "llvm-ar: error: unknown option -\n");
        assert!(e.stdout.starts_with("Usage: llvm-ar "));
        let Parsed::Exit(e) = llvm_ar("llvm-ar", &w(&["ra"])) else {
            panic!()
        };
        assert_eq!(
            (e.stdout.as_str(), e.stderr.as_str()),
            (
                "",
                "llvm-ar: error: expected [relpos] for 'a', 'b', or 'i' modifier\n"
            )
        );
        let Parsed::Exit(e) = llvm_ar("llvm-ar", &w(&["t", "t.a", "--format"])) else {
            panic!()
        };
        assert_eq!(e.stderr, "llvm-ar: error: format requires an argument\n");
        let Parsed::Exit(e) = llvm_ar("llvm-ar", &w(&["-M", "t.a"])) else {
            panic!()
        };
        assert_eq!(
            e.stderr,
            "llvm-ar: error: cannot mix -M and other options\n"
        );
        assert_eq!(
            llvm_ranlib("llvm-ranlib", &w(&["-vD", "a.a"]))
                .unwrap_err()
                .stderr,
            "llvm-ranlib: error: Invalid option: '-vD'\n"
        );
        assert_eq!(
            llvm_ranlib("llvm-ranlib", &w(&["-Dx", "a.a"]))
                .unwrap_err()
                .stderr,
            "llvm-ranlib: error: Invalid option: '-x'\n"
        );
    }
}

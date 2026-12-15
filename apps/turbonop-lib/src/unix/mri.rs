//! MRI scripts (`ar -M`, C94 to C104).
//!
//! **GNU** (measured): one command per line, keywords in lower or upper
//! case, `*` and `;` starting comments, a `+` ending a line continuing it,
//! names separated by commas and spaces; quotes, tabs, and CRs echoed to
//! standard output and otherwise ignored. Syntax errors are reported on
//! standard output and the script goes on; other errors (each naming its
//! command's first line, in `llvm-ar`'s words where it has them) stop it with
//! status 9 (unless standard input is a terminal, which is prompted with
//! `AR >`). `OPEN` and `CREATE` work on a file `stXXXXXX` in the current
//! directory, which `SAVE` renames over the archive (and which is left
//! behind without one).
//!
//! **LLVM** follows `llvm-ar.cpp`'s `runMRIScript` of LLVM 24
//! (llvm-project `c74b358f44c3`).

use std::path::PathBuf;

use turbonop_archive::unix::Dialect;

use super::listing;
use super::localtime::Call;
use super::read;
use super::run::{self, Bytes, Item, Plan, Run, Stdin, Stop};

/// The lines of standard input, each with whether a newline ended it.
struct Lines {
    bytes: Vec<u8>,
    at: usize,
    terminal: bool,
}

impl Lines {
    fn new(stdin: &Stdin) -> Self {
        match stdin {
            Stdin::Bytes(b) => Lines {
                bytes: b.clone(),
                at: 0,
                terminal: false,
            },
            Stdin::None => Lines {
                bytes: Vec::new(),
                at: 0,
                terminal: false,
            },
            Stdin::Process => {
                use std::io::{IsTerminal, Read};
                if std::io::stdin().is_terminal() {
                    Lines {
                        bytes: Vec::new(),
                        at: 0,
                        terminal: true,
                    }
                } else {
                    let mut b = Vec::new();
                    let _ = std::io::stdin().read_to_end(&mut b);
                    Lines {
                        bytes: b,
                        at: 0,
                        terminal: false,
                    }
                }
            }
        }
    }

    /// The next line, and whether a newline ended it.
    fn next(&mut self) -> Option<(String, bool)> {
        if self.terminal {
            let mut s = String::new();
            let n = std::io::stdin().read_line(&mut s).ok()?;
            if n == 0 {
                return None;
            }
            let ended = s.ends_with('\n');
            if ended {
                s.pop();
            }
            return Some((s, ended));
        }
        if self.at >= self.bytes.len() {
            return None;
        }
        let rest = &self.bytes[self.at..];
        let (line, ended, used) = match rest.iter().position(|&b| b == b'\n') {
            Some(i) => (&rest[..i], true, i + 1),
            None => (rest, false, rest.len()),
        };
        self.at += used;
        Some((String::from_utf8_lossy(line).into_owned(), ended))
    }
}

/// GNU's keywords.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Keyword {
    Create,
    Open,
    AddMod,
    AddLib,
    Delete,
    Replace,
    Extract,
    List,
    Directory,
    Verbose,
    Clear,
    Save,
    End,
}

fn keyword(w: &str) -> Option<Keyword> {
    let k = [
        ("create", Keyword::Create),
        ("open", Keyword::Open),
        ("addmod", Keyword::AddMod),
        ("addlib", Keyword::AddLib),
        ("delete", Keyword::Delete),
        ("replace", Keyword::Replace),
        ("extract", Keyword::Extract),
        ("list", Keyword::List),
        ("directory", Keyword::Directory),
        ("verbose", Keyword::Verbose),
        ("clear", Keyword::Clear),
        ("save", Keyword::Save),
        ("end", Keyword::End),
    ];
    k.iter()
        .find(|(n, _)| *n == w || n.to_ascii_uppercase() == w)
        .map(|(_, k)| *k)
}

/// A line's words (`(` and `)` words of their own), what it echoes, and
/// whether a `+` at its end continues it.
fn words(line: &str, echo: &mut Vec<u8>) -> (Vec<String>, bool) {
    let continued = line.ends_with('+');
    let line = if continued {
        &line[..line.len() - 1]
    } else {
        line
    };
    let line = &line[..line.find(['*', ';']).unwrap_or(line.len())];
    let mut out = Vec::new();
    let mut w = String::new();
    let flush = |w: &mut String, out: &mut Vec<String>| {
        if !w.is_empty() {
            out.push(std::mem::take(w));
        }
    };
    for c in line.chars() {
        match c {
            ' ' | ',' => flush(&mut w, &mut out),
            '\t' | '"' | '\r' => {
                echo.extend_from_slice(c.to_string().as_bytes());
                flush(&mut w, &mut out);
            }
            '(' | ')' => {
                flush(&mut w, &mut out);
                out.push(c.to_string());
            }
            _ => w.push(c),
        }
    }
    flush(&mut w, &mut out);
    (out, continued)
}

/// The archive a GNU script works on.
struct Current {
    /// Where `SAVE` puts it.
    output: String,
    /// Its working file (`stXXXXXX`).
    temp: String,
    members: Vec<Item>,
    /// What `CLEAR` goes back to.
    initial: Vec<Item>,
}

/// A working file's name: `st` and six letters and digits.
fn temp_name(r: &Run<'_>) -> String {
    const CHARS: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
    let seed = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let mut x =
        u64::try_from(seed % u128::from(u64::MAX)).unwrap_or(1) ^ u64::from(std::process::id());
    for _ in 0..8 {
        let mut s = String::from("st");
        for _ in 0..6 {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            s.push(char::from(CHARS[usize::try_from(x % 62).unwrap_or(0)]));
        }
        if !r.env.path(&s).exists() {
            return s;
        }
    }
    "stturbo".into()
}

/// A GNU `tv` line of an archive's member.
fn verbose_line(m: &read::Member, tz: Option<&str>) -> String {
    let mode = u32::from_str_radix(&m.mode, 8).unwrap_or(0);
    let date = listing::date(run::strtoll(&m.date), tz, Call::Localtime);
    let mut s = listing::line_start(
        &listing::gnu_mode(mode),
        m.uid.parse().unwrap_or(0),
        m.gid.parse().unwrap_or(0),
        m.size,
        &date,
    );
    s.push_str(&m.name);
    s.push('\n');
    s
}

/// A GNU `tv` line of an item.
fn item_verbose_line(m: &Item, tz: Option<&str>) -> String {
    verbose_line(
        &read::Member {
            name: m.name.clone(),
            header: 0,
            data_offset: 0,
            size: m.size,
            date: crate::bytes::text(m.fields.date()),
            uid: crate::bytes::text(m.fields.uid()),
            gid: crate::bytes::text(m.fields.gid()),
            mode: crate::bytes::text(m.fields.mode()),
            origin: None,
        },
        tz,
    )
}

/// An archive's members as items (`OPEN`, `ADDLIB`).
fn archive_items(r: &Run<'_>, name: &str) -> Option<(read::Archive, Vec<Item>)> {
    let map = run::map(&r.env.path(name)).ok()?;
    let a = read::gnu(map).ok()?;
    let items = a
        .members
        .iter()
        .map(|m| {
            let (start, len) = a.range(m);
            Item {
                name: m.name.clone(),
                origin: m.origin,
                fields: run::fields(&m.date, &m.uid, &m.gid, &m.mode),
                size: m.size,
                bytes: Some(Bytes {
                    map: std::sync::Arc::clone(&a.map),
                    start,
                    len,
                }),
                folded: None,
            }
        })
        .collect();
    Some((a, items))
}

/// A file as a new member.
fn file_item(r: &Run<'_>, file: &str) -> Option<Item> {
    let path = r.env.path(file);
    let meta = std::fs::metadata(&path).ok().filter(|m| !m.is_dir())?;
    let map = run::map(&path).ok()?;
    Some(Item {
        name: run::base_name(file).to_string(),
        origin: None,
        fields: run::new_fields(r, &meta, true),
        size: map.as_slice().len() as u64,
        bytes: Some(Bytes::all(map)),
        folded: None,
    })
}

/// The names in a `(...)` list, and the words after it.
fn module_list(args: &[String]) -> (Option<Vec<String>>, &[String]) {
    if args.first().map(String::as_str) != Some("(") {
        return (None, args);
    }
    let end = args.iter().position(|a| a == ")").unwrap_or(args.len());
    let names = args[1..end].to_vec();
    (Some(names), args.get(end + 1..).unwrap_or(&[]))
}

/// Runs GNU `ar -M`.
pub fn gnu(r: &mut Run<'_>) -> i32 {
    let mut lines = Lines::new(&r.env.stdin);
    let terminal = lines.terminal;
    let mut current: Option<Current> = None;
    let mut verbose = false;
    let mut number = 0usize;
    let mut previous_error = false;
    let tz = r.env.var("TZ").map(str::to_string);
    loop {
        if terminal {
            r.stdout.extend_from_slice(b"AR >");
        }
        let Some((first, mut ended)) = lines.next() else {
            return 0;
        };
        number += 1;
        // (Errors name the line the command starts on.)
        r.script_line = Some(number);
        let mut echo = Vec::new();
        let (mut tokens, mut continued) = words(&first, &mut echo);
        while continued {
            if terminal {
                r.stdout.extend_from_slice(b"AR >");
            }
            let Some((more, e)) = lines.next() else {
                break;
            };
            number += 1;
            ended = e;
            let (t, c) = words(&more, &mut echo);
            tokens.extend(t);
            continued = c;
        }
        r.stdout.extend_from_slice(&echo);
        let syntax = |r: &mut Run<'_>, n: usize| {
            r.stdout
                .extend_from_slice(format!("script line {n}: syntax error\n").as_bytes());
        };
        let Some((word, args)) = tokens.split_first() else {
            previous_error = false;
            continue;
        };
        let Some(k) = keyword(word) else {
            syntax(r, number);
            if !args.is_empty() && !previous_error {
                syntax(r, number);
            }
            previous_error = true;
            continue;
        };
        previous_error = false;
        // An error that isn't syntax: the script stops (but at a terminal).
        let failed = |r: &mut Run<'_>, text: &str| -> Option<i32> {
            r.error(text);
            (!terminal).then_some(9)
        };
        match k {
            Keyword::End => return 0,
            Keyword::Create | Keyword::Open => {
                let Some(name) = args.first() else {
                    // (Measured: reported with the next line's number.)
                    syntax(r, number + 1);
                    continue;
                };
                let initial = if k == Keyword::Open {
                    match archive_items(r, name) {
                        Some((_, items)) => items,
                        None => {
                            if let Some(code) = failed(r, &format!("could not open library {name}"))
                            {
                                return code;
                            }
                            continue;
                        }
                    }
                } else {
                    Vec::new()
                };
                let temp = temp_name(r);
                let path = r.env.path(&temp);
                // (Not checked: `SAVE` writes the working file again, and
                // reports what fails.)
                let _ = if k == Keyword::Open {
                    std::fs::copy(r.env.path(name), &path).map(|_| ())
                } else {
                    std::fs::write(&path, turbonop_archive::MAGIC)
                };
                current = Some(Current {
                    output: name.clone(),
                    temp,
                    members: initial.clone(),
                    initial,
                });
            }
            Keyword::Verbose => verbose = !verbose,
            Keyword::Directory => {
                let Some(lib) = args.first() else {
                    syntax(r, number);
                    continue;
                };
                let (list, rest) = module_list(&args[1..]);
                let Some((a, _)) = archive_items(r, lib) else {
                    let text = format!("could not open library {lib}: No such file or directory");
                    if let Some(code) = failed(r, &text) {
                        return code;
                    }
                    continue;
                };
                let chosen: Vec<&read::Member> = match &list {
                    None => a.members.iter().collect(),
                    Some(names) => names
                        .iter()
                        .rev()
                        .filter_map(|n| a.members.iter().find(|m| m.name == *n))
                        .collect(),
                };
                let mut text = String::new();
                for m in chosen {
                    if verbose {
                        text.push_str(&verbose_line(m, tz.as_deref()));
                    } else {
                        text.push_str(&m.name);
                        text.push('\n');
                    }
                }
                match rest.first() {
                    Some(out) => {
                        let _ = std::fs::write(r.env.path(out), text.as_bytes());
                    }
                    None => r.stdout.extend_from_slice(text.as_bytes()),
                }
            }
            _ => {
                let Some(cur) = current.as_mut() else {
                    if k == Keyword::Clear {
                        continue;
                    }
                    if let Some(code) = failed(r, "no output archive has been opened") {
                        return code;
                    }
                    continue;
                };
                match k {
                    Keyword::AddMod => {
                        let mut added = Vec::new();
                        for f in args {
                            match file_item(r, f) {
                                Some(i) => added.push(i),
                                None => {
                                    if let Some(code) = failed(r, &format!("could not open {f}")) {
                                        return code;
                                    }
                                }
                            }
                        }
                        cur.members.splice(0..0, added);
                    }
                    Keyword::AddLib => {
                        let Some(lib) = args.first() else {
                            syntax(r, number);
                            continue;
                        };
                        let (list, _) = module_list(&args[1..]);
                        let Some((_, items)) = archive_items(r, lib) else {
                            if let Some(code) = failed(
                                r,
                                &format!("could not open library {lib}: No such file or directory"),
                            ) {
                                return code;
                            }
                            continue;
                        };
                        match list {
                            None => {
                                for i in items {
                                    cur.members.insert(0, i);
                                }
                            }
                            Some(names) => {
                                for n in names.iter().rev() {
                                    if let Some(i) = items.iter().find(|i| i.name == *n) {
                                        cur.members.insert(0, i.clone());
                                    }
                                }
                            }
                        }
                    }
                    Keyword::Delete => {
                        for m in args {
                            match cur.members.iter().position(|i| i.name == *m) {
                                Some(i) => {
                                    cur.members.remove(i);
                                }
                                None => {
                                    if let Some(code) = failed(r, &format!("'{m}' was not found")) {
                                        return code;
                                    }
                                }
                            }
                        }
                    }
                    Keyword::Replace => {
                        for m in args {
                            let at = cur.members.iter().position(|i| i.name == run::base_name(m));
                            if at.is_none() {
                                r.error(&format!("'{m}' was not found"));
                            }
                            match file_item(r, m) {
                                Some(item) => match at {
                                    Some(i) => cur.members[i] = item,
                                    None => cur.members.push(item),
                                },
                                None => {
                                    if let Some(code) = failed(r, &format!("could not open {m}")) {
                                        return code;
                                    }
                                }
                            }
                        }
                    }
                    Keyword::Extract => {
                        for m in args {
                            match cur.members.iter().find(|i| i.name == *m) {
                                Some(i) => {
                                    if verbose {
                                        r.stdout.extend_from_slice(format!("x - {m}\n").as_bytes());
                                    }
                                    let _ = std::fs::write(r.env.path(&i.name), i.data());
                                }
                                None => r.error(&format!("'{m}' was not found")),
                            }
                        }
                    }
                    Keyword::List => {
                        let mut text = format!("open archive: {}\n", cur.temp);
                        for m in &cur.members {
                            text.push_str(&item_verbose_line(m, tz.as_deref()));
                        }
                        r.stdout.extend_from_slice(text.as_bytes());
                    }
                    Keyword::Clear => cur.members = cur.initial.clone(),
                    Keyword::Save => {
                        let Some(cur) = current.take() else {
                            continue;
                        };
                        let plan = Plan {
                            members: cur.members,
                            thin: false,
                            dialect: Dialect::Gnu,
                            symtab: true,
                            deterministic: true,
                        };
                        if let Err(run::Fatal(t)) = run::write_plan(r, &cur.temp, plan) {
                            r.line(&t);
                            if !terminal {
                                return 9;
                            }
                            continue;
                        }
                        let from: PathBuf = r.env.path(&cur.temp);
                        if let Err(e) = std::fs::rename(&from, r.env.path(&cur.output)) {
                            let _ = std::fs::remove_file(&from);
                            if let Some(code) =
                                failed(r, &format!("{}: {}", cur.output, run::io_text(&e)))
                            {
                                return code;
                            }
                        }
                    }
                    _ => {}
                }
            }
        }
        if !ended {
            // (A last line without a newline: measured as a syntax error,
            // after the command ran.)
            syntax(r, number);
        }
    }
}

/// Runs `llvm-ar -M` (`runMRIScript`), `thin` from `--thin`.
pub fn llvm(r: &mut Run<'_>, thin: bool) -> i32 {
    let text: Vec<u8> = match &r.env.stdin {
        Stdin::Bytes(b) => b.clone(),
        Stdin::None => Vec::new(),
        Stdin::Process => {
            use std::io::Read;
            let mut b = Vec::new();
            let _ = std::io::stdin().read_to_end(&mut b);
            b
        }
    };
    let text = String::from_utf8_lossy(&text).into_owned();
    let mut c = super::args::Command::index("", true);
    c.thin = thin;
    c.full_path = thin;
    let mut create = false;
    let mut saved = false;
    let mut members: Vec<Item> = Vec::new();
    let mut number = 0usize;
    let mut lines: Vec<&str> = text.split('\n').collect();
    if text.ends_with('\n') || text.is_empty() {
        lines.pop();
    }
    for raw in lines {
        number += 1;
        r.script_line = Some(number);
        let line = raw.split(';').next().unwrap_or("");
        let line = line.split('*').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        let (command, rest) = line.split_once(' ').unwrap_or((line, ""));
        let mut rest = rest.trim();
        if rest.starts_with('"') && rest.ends_with('"') && !rest.is_empty() {
            rest = rest
                .get(1..rest.len().saturating_sub(1).max(1))
                .unwrap_or("");
        }
        let result = match command.to_ascii_lowercase().as_str() {
            "addlib" => {
                if create {
                    super::llvm::mri_add_library(r, &c, &mut members, rest)
                } else {
                    Err(r.fail("no output archive has been opened", 1))
                }
            }
            "addmod" => {
                if create {
                    super::llvm::mri_add_file(r, &c, &mut members, rest)
                } else {
                    Err(r.fail("no output archive has been opened", 1))
                }
            }
            "create" | "createthin" => {
                if command.eq_ignore_ascii_case("createthin") {
                    c.thin = true;
                    c.full_path = true;
                }
                create = true;
                if !c.archive.is_empty() {
                    Err(r.fail("editing multiple archives not supported", 1))
                } else if saved {
                    Err(r.fail("file already saved", 1))
                } else if rest.is_empty() {
                    Err(r.fail("missing archive name", 1))
                } else {
                    c.archive = rest.to_string();
                    Ok(())
                }
            }
            "delete" => {
                super::llvm::mri_delete(&c, &mut members, rest);
                Ok(())
            }
            "save" => {
                saved = true;
                Ok(())
            }
            "end" => Ok(()),
            _ => Err(r.fail(&format!("unknown command: {command}"), 1)),
        };
        if let Err(Stop(code)) = result {
            return code;
        }
    }
    r.script_line = None;
    if saved && c.archive.is_empty() {
        // (`writeArchive` of no name.)
        r.error("No such file or directory");
        return 1;
    }
    if saved {
        c.op = super::args::Operation::Replace;
        if let Err(Stop(code)) = super::llvm::write_operation(r, &mut c, None, Some(members)) {
            return code;
        }
    }
    0
}

//! GNU `ar` and `ranlib`: their operations as docs/clean-room/ar-commands.md
//! states them (measured: C38 to C71, C78 to C93), on archives read as GNU
//! `ar` reads them ([`super::read::gnu`]) and written with GNU's
//! conventions.
//!
//! Member names are matched by base name (by the whole path with `P`,
//! C55, C56); with names, `t`, `p`, and `x` take them in argument order,
//! each the next member of that name not yet taken (C59, C60, C66); a
//! member carried over keeps its header's fields in any mode (C79); a
//! rewritten archive's names lose their directories without `P` (C56).

use std::sync::Arc;

use turbonop_archive::unix::Dialect;
use turbonop_archive::{MAGIC, THIN_MAGIC};

use super::args::{self, Command, Operation, Parsed, Place};
use super::listing;
use super::localtime::Call;
use super::read::{self, Archive, Member, Refusal};
use super::response_files;
use super::run::{self, Bytes, Item, Plan, Run, Stop};

/// The targets `--target` accepts (this build's).
const TARGETS: &[&str] = &[
    "elf64-x86-64",
    "elf32-i386",
    "elf32-iamcu",
    "elf32-x86-64",
    "pei-i386",
    "pe-x86-64",
    "pei-x86-64",
    "elf64-little",
    "elf64-big",
    "elf32-little",
    "elf32-big",
    "pe-bigobj-x86-64",
    "pe-i386",
    "pe-bigobj-i386",
    "pdb",
    "srec",
    "symbolsrec",
    "verilog",
    "tekhex",
    "binary",
    "ihex",
    "plugin",
    "default",
];

/// What a file that is neither an archive nor an object is (`llvm-ar`'s
/// words).
const NOT_RECOGNIZED: &str = "The file was not recognized as a valid object file";

/// Expands `@file`s and takes turbonop-lib's options: the arguments left, or
/// the status the run stops with.
fn prepare(r: &mut Run<'_>, args: &[String]) -> Result<Vec<String>, i32> {
    let mut args = match response_files::gnu_expand(args, &r.env.cwd) {
        Ok(a) => a,
        Err(e) => {
            r.error(&e);
            return Err(1);
        }
    };
    let options = args::take_turbonop_lib(&mut args).map_err(|e| {
        r.error(&e);
        1
    })?;
    run::apply_settings(r, &options).map_err(|e| {
        r.error(&e);
        1
    })?;
    Ok(args)
}

/// Runs GNU `ar` on `args`.
pub fn ar(r: &mut Run<'_>, args: &[String]) -> i32 {
    let args = match prepare(r, args) {
        Ok(a) => a,
        Err(code) => return code,
    };
    let posixly = r.env.var("POSIXLY_CORRECT").is_some();
    let c = match args::gnu_ar(&r.prog, &args, posixly) {
        Parsed::Exit(e) => {
            r.stdout.extend_from_slice(e.stdout.as_bytes());
            r.stderr.push_str(&e.stderr);
            return e.code;
        }
        Parsed::Mri { .. } => return super::mri::gnu(r),
        Parsed::Warned(w, c) => {
            r.stderr.push_str(&w);
            c
        }
        Parsed::Run(c) => c,
    };
    match execute(r, &c) {
        Ok(()) => 0,
        Err(Stop(code)) => code,
    }
}

/// The name a command-line argument is matched by: its last component
/// (its whole path with `P`).
fn key<'a>(c: &Command, arg: &'a str) -> &'a str {
    if c.full_path {
        arg
    } else {
        run::base_name(arg)
    }
}

/// The first 15 bytes of a name (`f`), on a character's boundary.
fn truncated(name: &str) -> String {
    let mut n = 15.min(name.len());
    while !name.is_char_boundary(n) {
        n -= 1;
    }
    name[..n].to_string()
}

/// Opens the archive `c` names: `None` if it doesn't exist.
fn open(r: &mut Run<'_>, name: &str) -> Result<Option<Archive>, Stop> {
    let path = r.env.path(name);
    match std::fs::metadata(&path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(r.fail(&format!("{name}: {}", run::io_text(&e)), 1)),
        Ok(m) if m.is_dir() => {
            return Err(r.fail(&format!("{name}: {NOT_RECOGNIZED}"), 1));
        }
        Ok(_) => {}
    }
    let map = run::map(&path).map_err(|e| r.fail(&format!("{name}: {}", run::io_text(&e)), 1))?;
    match read::gnu(map) {
        Ok(a) => Ok(Some(a)),
        Err(Refusal::NotArchive | Refusal::Malformed(_)) => {
            Err(r.fail(&format!("{name}: {NOT_RECOGNIZED}"), 1))
        }
    }
}

/// The name GNU `ar` lists a member by: in a thin archive, its path from
/// here (the archive's directory first, C62), or a regular archive's
/// member's own name.
fn shown_name(r: &Run<'_>, archive: &str, a: &Archive, m: &Member) -> String {
    if !a.thin {
        return m.name.clone();
    }
    if let Some(origin) = m.origin {
        let path = run::thin_member_path(archive, &m.name);
        if let Ok(map) = run::map(&r.env.path(&path))
            && let Ok(inner) = read::gnu(map)
            && let Some(n) = inner.members.iter().find(|x| x.header == origin)
        {
            return n.name.clone();
        }
        return m.name.clone();
    }
    run::thin_member_path(archive, &m.name)
}

/// A member's data: in the archive, or a thin one's from its file (a
/// regular archive's member from that archive).
fn member_bytes(r: &Run<'_>, archive: &str, a: &Archive, m: &Member) -> std::io::Result<Bytes> {
    if !a.thin {
        let (start, len) = a.range(m);
        return Ok(Bytes {
            map: Arc::clone(&a.map),
            start,
            len,
        });
    }
    let path = run::thin_member_path(archive, &m.name);
    let map = run::map(&r.env.path(&path))?;
    if let Some(origin) = m.origin {
        let inner =
            read::gnu(Arc::clone(&map)).map_err(|_| std::io::Error::other("not an archive"))?;
        let n = inner
            .members
            .iter()
            .find(|x| x.header == origin)
            .ok_or_else(|| std::io::Error::other("no such member"))?;
        let (start, len) = inner.range(n);
        return Ok(Bytes { map, start, len });
    }
    Ok(Bytes::all(map))
}

/// The members `names` select (C59): in argument order, each the next
/// member of its name not yet taken (with `N`, the `count`-th), and the
/// names none matched.
fn select<'a>(c: &Command, a: &'a Archive, names: &[String]) -> (Vec<&'a Member>, Vec<String>) {
    if names.is_empty() {
        return (a.members.iter().collect(), Vec::new());
    }
    let mut taken = vec![false; a.members.len()];
    let mut out = Vec::new();
    let mut missing = Vec::new();
    for n in names {
        let k = key(c, n);
        let found = match c.count {
            Some(count) => a
                .members
                .iter()
                .enumerate()
                .filter(|(_, m)| m.name == k)
                .nth(
                    usize::try_from(count)
                        .unwrap_or(usize::MAX)
                        .saturating_sub(1),
                )
                .map(|(i, _)| i)
                .filter(|&i| !taken[i]),
            None => a
                .members
                .iter()
                .enumerate()
                .find(|(i, m)| !taken[*i] && m.name == k)
                .map(|(i, _)| i),
        };
        match found {
            Some(i) => {
                taken[i] = true;
                out.push(&a.members[i]);
            }
            None => missing.push(n.clone()),
        }
    }
    (out, missing)
}

fn execute(r: &mut Run<'_>, c: &Command) -> Result<(), Stop> {
    if let Some(t) = &c.target
        && !TARGETS.contains(&t.as_str())
    {
        return Err(r.fail(&format!("{}: unknown target", c.archive), 1));
    }
    match c.op {
        Operation::Table if c.s => index(r, c, &c.archive, false),
        Operation::Table | Operation::Print | Operation::Extract => read_operation(r, c),
        Operation::Index => index(r, c, &c.archive, false),
        Operation::Delete | Operation::Move | Operation::Quick | Operation::Replace => {
            write_operation(r, c)
        }
    }
}

/// `t`, `p`, `x`.
fn read_operation(r: &mut Run<'_>, c: &Command) -> Result<(), Stop> {
    let Some(a) = open(r, &c.archive)? else {
        return Err(r.fail(
            &format!("unable to load '{}': No such file or directory", c.archive),
            9,
        ));
    };
    if c.op == Operation::Extract && a.thin {
        return Err(r.fail("extracting from a thin archive is not supported", 1));
    }
    let (chosen, missing) = select(c, &a, &c.members);
    let tz = r.env.var("TZ").map(str::to_string);
    for m in chosen {
        match c.op {
            Operation::Table => {
                let mut line = String::new();
                if c.verbose {
                    let mode = u32::from_str_radix(&m.mode, 8).unwrap_or(0);
                    let date = listing::date(run::strtoll(&m.date), tz.as_deref(), Call::Localtime);
                    line.push_str(&listing::line_start(
                        &listing::gnu_mode(mode),
                        m.uid.parse().unwrap_or(0),
                        m.gid.parse().unwrap_or(0),
                        m.size,
                        &date,
                    ));
                }
                line.push_str(&shown_name(r, &c.archive, &a, m));
                if c.offsets && !a.thin {
                    line.push_str(&format!(" 0x{:x}", m.data_offset));
                }
                line.push('\n');
                r.stdout.extend_from_slice(line.as_bytes());
            }
            Operation::Print => {
                if c.verbose {
                    let name = shown_name(r, &c.archive, &a, m);
                    r.stdout
                        .extend_from_slice(format!("\n<{name}>\n\n").as_bytes());
                }
                match member_bytes(r, &c.archive, &a, m) {
                    Ok(b) => r.stdout.extend_from_slice(b.slice()),
                    Err(e) => {
                        let name = shown_name(r, &c.archive, &a, m);
                        return Err(r.fail(&format!("{name}: {}", run::io_text(&e)), 1));
                    }
                }
            }
            _ => extract(r, c, &a, m)?,
        }
    }
    for n in missing {
        r.warning(&format!("'{n}' was not found"));
    }
    Ok(())
}

/// Extracts one member (C66 to C69).
fn extract(r: &mut Run<'_>, c: &Command, a: &Archive, m: &Member) -> Result<(), Stop> {
    let shown = match &c.output {
        Some(d) => format!("{d}/{}", m.name),
        None => m.name.clone(),
    };
    if c.verbose {
        r.stdout
            .extend_from_slice(format!("x - {shown}\n").as_bytes());
    }
    let path = r.env.path(&shown);
    let data = a.data(m);
    let written = std::fs::write(&path, data);
    if let Err(e) = written {
        // (A read-only file there is removed: measured.)
        let _ = std::fs::remove_file(&path);
        return Err(r.fail(&format!("{shown}: {}", run::io_text(&e)), 1));
    }
    let mode = u32::from_str_radix(&m.mode, 8).unwrap_or(0o644) & 0o7777;
    set_mode(&path, mode);
    if c.original_dates {
        let t = run::strtoll(&m.date);
        set_mtime(&path, t);
    }
    Ok(())
}

/// Sets a file's permission bits.
pub fn set_mode(path: &std::path::Path, mode: u32) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode));
    }
    #[cfg(not(unix))]
    {
        let _ = (path, mode);
    }
}

/// Sets a file's modification (and access) time.
pub fn set_mtime(path: &std::path::Path, t: i64) {
    let time = if t >= 0 {
        std::time::UNIX_EPOCH + std::time::Duration::from_secs(t.unsigned_abs())
    } else {
        std::time::UNIX_EPOCH - std::time::Duration::from_secs(t.unsigned_abs())
    };
    if let Ok(f) = std::fs::OpenOptions::new().write(true).open(path) {
        let _ = f.set_times(
            std::fs::FileTimes::new()
                .set_modified(time)
                .set_accessed(time),
        );
    }
}

/// The members of an archive, as items to write again (each keeps its
/// header's fields, C79).
fn old_items(r: &mut Run<'_>, archive: &str, a: &Archive) -> Result<Vec<Item>, Stop> {
    let mut out = Vec::with_capacity(a.members.len());
    for m in &a.members {
        let bytes = match member_bytes(r, archive, a, m) {
            Ok(b) => Some(b),
            Err(_) if a.thin => None,
            Err(e) => return Err(r.fail(&format!("{}: {}", m.name, run::io_text(&e)), 1)),
        };
        out.push(Item {
            name: m.name.clone(),
            origin: m.origin,
            fields: run::fields(&m.date, &m.uid, &m.gid, &m.mode),
            size: m.size,
            bytes,
            folded: None,
        });
    }
    Ok(out)
}

/// `s` (and `ranlib`): writes the archive again with an index, its members
/// as they are (C71, F57); `touch` (`ranlib -t`) needs one there already.
fn index(r: &mut Run<'_>, c: &Command, name: &str, touch: bool) -> Result<(), Stop> {
    let Some(a) = open(r, name)? else {
        return Err(r.fail(
            &format!("unable to open '{name}': No such file or directory"),
            1,
        ));
    };
    if touch && !a.has_index {
        return Err(r.fail(&format!("{name}: no symbol index to update"), 1));
    }
    let members = old_items(r, name, &a)?;
    let plan = Plan {
        members,
        thin: a.thin,
        dialect: Dialect::Gnu,
        symtab: true,
        deterministic: c.is_deterministic(),
    };
    drop(a);
    run::write_plan(r, name, plan).map_err(|run::Fatal(t)| {
        r.line(&t);
        Stop(1)
    })
}

/// A file named on the command line, checked and mapped (C41).
fn input(
    r: &mut Run<'_>,
    file: &str,
) -> Result<(Arc<turbonop_mmap::Mmap>, std::fs::Metadata), Stop> {
    if file.is_empty() {
        return Err(r.fail(": No such file or directory", 1));
    }
    let path = r.env.path(file);
    let meta = std::fs::metadata(&path)
        .map_err(|e| r.fail(&format!("{file}: {}", run::io_text(&e)), 1))?;
    if meta.is_dir() {
        return Err(r.fail(&format!("{file}: {NOT_RECOGNIZED}"), 1));
    }
    let map = run::map(&path).map_err(|e| r.fail(&format!("{file}: {}", run::io_text(&e)), 1))?;
    Ok((map, meta))
}

/// The new members a file named on the command line gives (F55, F56): the
/// file; in a thin archive, its path from the archive's directory, and a
/// regular archive's members (as `/<offset>:<header>`) or a thin one's.
fn new_items(r: &mut Run<'_>, c: &Command, file: &str, thin: bool) -> Result<Vec<Item>, Stop> {
    let (map, meta) = input(r, file)?;
    let deterministic = c.is_deterministic();
    let name = if thin {
        if std::path::Path::new(file).is_absolute() {
            file.to_string()
        } else {
            run::relative_to_archive(&r.env.cwd, &c.archive, file)
        }
    } else {
        let n = if c.full_path {
            file
        } else {
            run::base_name(file)
        };
        if c.truncate {
            truncated(n)
        } else {
            n.to_string()
        }
    };
    if thin && (map.as_slice().starts_with(MAGIC) || map.as_slice().starts_with(THIN_MAGIC)) {
        let inner = read::gnu(Arc::clone(&map))
            .map_err(|_| r.fail(&format!("{file}: {NOT_RECOGNIZED}"), 1))?;
        let mut out = Vec::new();
        for m in &inner.members {
            let item = if inner.thin {
                let path = run::thin_member_path(file, &m.name);
                let bytes = run::map(&r.env.path(&path)).ok().map(Bytes::all);
                Item {
                    name: if std::path::Path::new(&m.name).is_absolute() {
                        m.name.clone()
                    } else {
                        run::relative_to_archive(&r.env.cwd, &c.archive, &path)
                    },
                    origin: m.origin,
                    fields: run::fields(&m.date, &m.uid, &m.gid, &m.mode),
                    size: m.size,
                    bytes,
                    folded: None,
                }
            } else {
                let (start, len) = inner.range(m);
                Item {
                    name: name.clone(),
                    origin: Some(m.header),
                    fields: run::fields(&m.date, &m.uid, &m.gid, &m.mode),
                    size: m.size,
                    bytes: Some(Bytes {
                        map: Arc::clone(&map),
                        start,
                        len,
                    }),
                    folded: None,
                }
            };
            out.push(item);
        }
        return Ok(out);
    }
    Ok(vec![Item {
        name,
        origin: None,
        fields: run::new_fields(r, &meta, deterministic),
        size: map.as_slice().len() as u64,
        bytes: Some(Bytes::all(map)),
        folded: None,
    }])
}

/// A file's modification time.
fn mtime(r: &Run<'_>, file: &str) -> i64 {
    std::fs::metadata(r.env.path(file)).map_or(0, |m| run::Stat::of(&m).mtime)
}

/// `d`, `m`, `q`, `r`.
fn write_operation(r: &mut Run<'_>, c: &Command) -> Result<(), Stop> {
    let old = open(r, &c.archive)?;
    if let Some(a) = &old {
        if a.thin && !c.thin {
            return Err(r.fail(
                &format!(
                    "cannot convert the thin archive {} to a regular one",
                    c.archive
                ),
                1,
            ));
        }
        if !a.thin && c.thin {
            return Err(r.fail(
                &format!(
                    "cannot convert the regular archive {} to a thin one",
                    c.archive
                ),
                1,
            ));
        }
    } else {
        // (In a directory that isn't there: no "creating".)
        let path = r.env.path(&c.archive);
        if let Some(dir) = path.parent()
            && !dir.as_os_str().is_empty()
            && !dir.is_dir()
        {
            return Err(r.fail(&format!("{}: No such file or directory", c.archive), 1));
        }
        if !c.create {
            r.warning(&format!("creating {}", c.archive));
        }
    }
    let thin = c.thin || old.as_ref().is_some_and(|a| a.thin);
    let mut list = match &old {
        Some(a) => old_items(r, &c.archive, a)?,
        None => Vec::new(),
    };
    let mut verbose = String::new();
    let mut first_named: Option<usize> = None;
    match c.op {
        Operation::Delete => {
            for n in &c.members {
                let k = key(c, n);
                let at = match c.count {
                    Some(count) => list
                        .iter()
                        .enumerate()
                        .filter(|(_, m)| m.name == k)
                        .nth(
                            usize::try_from(count)
                                .unwrap_or(usize::MAX)
                                .saturating_sub(1),
                        )
                        .map(|(i, _)| i),
                    None => list.iter().position(|m| m.name == k),
                };
                match at {
                    Some(i) => {
                        list.remove(i);
                        if c.verbose {
                            verbose.push_str(&format!("d - {n}\n"));
                        }
                    }
                    None if c.verbose => verbose.push_str(&format!("'{n}' was not found\n")),
                    None => {}
                }
            }
            if c.members.is_empty() && old.is_some() {
                return Ok(());
            }
        }
        Operation::Move => {
            let mut moved = vec![false; list.len()];
            for n in &c.members {
                let k = key(c, n);
                match list
                    .iter()
                    .enumerate()
                    .position(|(i, m)| !moved[i] && m.name == k)
                {
                    Some(i) => moved[i] = true,
                    None => {
                        r.stdout.extend_from_slice(verbose.as_bytes());
                        return Err(r.fail(&format!("'{n}' was not found in {}", c.archive), 1));
                    }
                }
                if c.verbose {
                    verbose.push_str(&format!("m - {n}\n"));
                }
            }
            if c.members.is_empty() {
                return Ok(());
            }
            let mut go = Vec::new();
            let mut stay = Vec::new();
            for (item, m) in list.into_iter().zip(moved) {
                if m {
                    go.push(item);
                } else {
                    stay.push(item);
                }
            }
            list = stay;
            let at = anchor(c, &list).unwrap_or(list.len());
            list.splice(at..at, go);
        }
        _ => {
            // `q`, `r`, and `qs` (C50). Each file named is matched only
            // against the archive's own members not replaced yet in this
            // run (C107); one placed by `a`, `b`, or `i` goes right after
            // or before the anchor as it then stands (C108).
            let replace = c.op != Operation::Quick || c.s;
            let mut matchable = vec![true; list.len()];
            let mut named = vec![false; list.len()];
            let relpos = c.relpos.as_deref().map(|p| key(c, p).to_string());
            let anchored = relpos.is_some() && anchor(c, &list).is_some();
            let place = |list: &mut Vec<Item>,
                         matchable: &mut Vec<bool>,
                         named: &mut Vec<bool>,
                         items: Vec<Item>| {
                for item in items {
                    let at = anchor(c, list).unwrap_or(list.len());
                    list.insert(at, item);
                    matchable.insert(at, false);
                    named.insert(at, true);
                }
            };
            for f in &c.members {
                let k = if c.truncate {
                    truncated(key(c, f))
                } else {
                    key(c, f).to_string()
                };
                // (With `f`, names compare truncated, C57.)
                let at = if replace {
                    list.iter().enumerate().position(|(i, m)| {
                        matchable[i] && (m.name == k || (c.truncate && truncated(&m.name) == k))
                    })
                } else {
                    None
                };
                if c.update
                    && let Some(i) = at
                    && mtime(r, f)
                        <= run::strtoll(std::str::from_utf8(list[i].fields.date()).unwrap_or("0"))
                {
                    // Not newer: checked and kept.
                    input(r, f)?;
                    continue;
                }
                let items = new_items(r, c, f, thin)?;
                match at {
                    Some(i) => {
                        if c.verbose {
                            verbose.push_str(&format!("r - {f}\n"));
                        }
                        let is_anchor = relpos.as_deref() == Some(list[i].name.as_str());
                        if anchored && !is_anchor {
                            list.remove(i);
                            matchable.remove(i);
                            named.remove(i);
                            place(&mut list, &mut matchable, &mut named, items);
                        } else {
                            let n = items.len();
                            list.splice(i..=i, items);
                            matchable.splice(i..=i, std::iter::repeat_n(false, n));
                            named.splice(i..=i, std::iter::repeat_n(true, n));
                        }
                    }
                    None => {
                        if c.verbose {
                            verbose.push_str(&format!("a - {f}\n"));
                        }
                        if anchored {
                            place(&mut list, &mut matchable, &mut named, items);
                        } else {
                            let n = items.len();
                            list.extend(items);
                            matchable.extend(std::iter::repeat_n(false, n));
                            named.extend(std::iter::repeat_n(true, n));
                        }
                    }
                }
            }
            first_named = named.iter().position(|&n| n);
        }
    }
    // (Rewritten, names lose their directories without `P`, C56.)
    if !c.full_path && !thin {
        for m in &mut list {
            m.name = run::base_name(&m.name).to_string();
        }
    }
    if c.truncate {
        for m in &mut list {
            m.name = truncated(&m.name);
        }
    }
    if let Some(text) = &c.libdeps {
        // (In place of one there; else after the first file named, C109.)
        let at = match list.iter().position(|m| m.name == "__.LIBDEP") {
            Some(i) => {
                list.remove(i);
                i
            }
            None => first_named.map_or(list.len(), |i| i + 1),
        };
        let mut data = text.as_bytes().to_vec();
        data.push(0);
        let size = data.len() as u64;
        list.insert(
            at,
            Item {
                name: "__.LIBDEP".into(),
                origin: None,
                fields: run::deterministic_fields(),
                size,
                bytes: Some(Bytes::all(Arc::new(turbonop_mmap::Mmap::from(data)))),
                folded: None,
            },
        );
    }
    r.stdout.extend_from_slice(verbose.as_bytes());
    let plan = Plan {
        members: list,
        thin,
        dialect: Dialect::Gnu,
        symtab: c.writes_index(),
        deterministic: c.is_deterministic(),
    };
    drop(old);
    run::write_plan(r, &c.archive, plan).map_err(|run::Fatal(t)| {
        r.line(&t);
        Stop(1)
    })
}

/// Where `a`, `b`, `i` put members in `list`: after or before the first
/// member named `relpos` (`None` without one, or if none is).
fn anchor(c: &Command, list: &[Item]) -> Option<usize> {
    let relpos = key(c, c.relpos.as_deref()?);
    let i = list.iter().position(|m| m.name == relpos)?;
    Some(match c.place {
        Some(Place::After) => i + 1,
        _ => i,
    })
}

/// Runs GNU `ranlib` on `args` (C85 to C87).
pub fn ranlib(r: &mut Run<'_>, args: &[String]) -> i32 {
    let args = match prepare(r, args) {
        Ok(a) => a,
        Err(code) => return code,
    };
    let posixly = r.env.var("POSIXLY_CORRECT").is_some();
    let c = match args::gnu_ranlib(&r.prog, &args, posixly) {
        Ok(c) => c,
        Err(e) => {
            r.stdout.extend_from_slice(e.stdout.as_bytes());
            r.stderr.push_str(&e.stderr);
            return e.code;
        }
    };
    r.stderr.push_str(&c.stderr);
    let command = Command {
        op: Operation::Index,
        s: true,
        index: Some(true),
        deterministic: Some(c.deterministic),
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
        archive: String::new(),
        members: Vec::new(),
        output: None,
        target: None,
        format: args::Format::Default,
    };
    for a in &c.archives {
        if let Err(Stop(code)) = index(r, &command, a, c.touch) {
            return code;
        }
    }
    0
}

//! `llvm-ar` and `llvm-ranlib`: their operations, following
//! `llvm/tools/llvm-ar/llvm-ar.cpp` of LLVM 24 (llvm-project
//! `c74b358f44c3`): `performOperation`, `performReadOperation`,
//! `doDisplayTable`, `doPrint`, `doExtract`, `computeInsertAction`,
//! `computeNewArchiveMembers`, `addMember`, `addChildMember`,
//! `performWriteOperation`, and `createSymbolTable`; on archives read as
//! `llvm/lib/Object/Archive.cpp` reads them ([`super::read::llvm`]).

use std::collections::BTreeMap;
use std::path::Path;
use std::sync::Arc;

use turbonop_archive::unix::{Dialect, symbols};
use turbonop_archive::{MAGIC, THIN_MAGIC};

use super::args::{self, Command, Format, Operation, Parsed, Place};
use super::listing;
use super::localtime::Call;
use super::read::{self, Archive, Member, Refusal};
use super::response_files;
use super::run::{self, Bytes, Item, Plan, Run, Stop};
use super::texts;

/// Prints a parse's `Exit` and returns its code.
fn exit(r: &mut Run<'_>, e: &args::Exit) -> i32 {
    r.stdout.extend_from_slice(e.stdout.as_bytes());
    r.stderr.push_str(&e.stderr);
    e.code
}

/// Runs `llvm-ar` on `args`.
pub fn ar(r: &mut Run<'_>, args: &[String]) -> i32 {
    let quoting = match args::llvm_rsp_quoting(&r.prog, args) {
        Ok(q) => q,
        Err(e) => return exit(r, &e),
    };
    let (mut args, printed) = response_files::llvm_expand(args, &r.env.cwd, quoting);
    r.stderr.push_str(&printed);
    let options = match args::take_turbonop_lib(&mut args) {
        Ok(o) => o,
        Err(e) => return exit(r, &args::llvm_fail(&r.prog, &e)),
    };
    if let Err(e) = run::apply_settings(r, &options) {
        return exit(r, &args::llvm_fail(&r.prog, &e));
    }
    let c = match args::llvm_ar(&r.prog, &args) {
        Parsed::Exit(e) => return exit(r, &e),
        Parsed::Mri { thin } => return super::mri::llvm(r, thin),
        Parsed::Run(c) | Parsed::Warned(_, c) => c,
    };
    let mut c = *c;
    match perform(r, &mut c) {
        Ok(()) => 0,
        Err(Stop(code)) => code,
    }
}

/// Runs `llvm-ranlib` on `args` (`ranlib_main`, C88).
pub fn ranlib(r: &mut Run<'_>, args: &[String]) -> i32 {
    let mut args = args.to_vec();
    let options = match args::take_turbonop_lib(&mut args) {
        Ok(o) => o,
        Err(e) => return exit(r, &args::llvm_fail(&r.prog, &e)),
    };
    if let Err(e) = run::apply_settings(r, &options) {
        return exit(r, &args::llvm_fail(&r.prog, &e));
    }
    let (deterministic, archives) = match args::llvm_ranlib(&r.prog, &args) {
        Ok(x) => x,
        Err(e) => return exit(r, &e),
    };
    for a in &archives {
        let mut c = index_command(a, deterministic);
        if let Err(Stop(code)) = perform(r, &mut c) {
            return code;
        }
    }
    if archives.is_empty() {
        r.stdout
            .extend_from_slice(texts::llvm_help(texts::stem(&r.prog)).as_bytes());
        r.error("an archive name must be specified");
        return 1;
    }
    0
}

/// `s` on `archive`.
pub fn index_command(archive: &str, deterministic: bool) -> Command {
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

/// `normalizePath`.
fn normalize<'a>(c: &Command, path: &'a str) -> &'a str {
    if c.full_path {
        path
    } else {
        run::base_name(path)
    }
}

/// `comparePaths`.
fn same(c: &Command, a: &str, b: &str) -> bool {
    normalize(c, a) == normalize(c, b)
}

/// `performOperation`: opens the archive (or not, for `r` and `q`) and runs
/// the operation.
fn perform(r: &mut Run<'_>, c: &mut Command) -> Result<(), Stop> {
    if let Some(o) = &c.output {
        // (`parseCommandLine`: the directory made, C28.)
        let p = r.env.path(o);
        let _ = std::fs::create_dir_all(&p);
        if !p.is_dir() {
            return Err(r.fail(&format!("'{o}' is not a directory"), 1));
        }
    }
    let path = r.env.path(&c.archive);
    let map = match run::map(&path) {
        Ok(m) => Some(m),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
        Err(e) => {
            // (A directory maps, as an empty file, on some systems.)
            let text = run::io_text(&e);
            return Err(r.fail(&format!("unable to open '{}': {text}", c.archive), 1));
        }
    };
    let map = match map {
        Some(m) if path.is_dir() => {
            drop(m);
            return Err(r.fail(
                &format!("unable to open '{}': Is a directory", c.archive),
                1,
            ));
        }
        m => m,
    };
    match map {
        Some(map) => {
            let a = match read::llvm(map) {
                Ok(a) => a,
                Err(Refusal::NotArchive) => {
                    return Err(r.fail(
                        &format!(
                            "unable to load '{}': file too small to be an archive",
                            c.archive
                        ),
                        1,
                    ));
                }
                Err(Refusal::Malformed(m)) => {
                    return Err(r.fail(&format!("unable to load '{}': {m}", c.archive), 1));
                }
            };
            if a.thin {
                c.full_path = true;
            }
            operate(r, c, Some(a))
        }
        None => {
            if !matches!(c.op, Operation::Quick | Operation::Replace) {
                return Err(r.fail(
                    &format!("unable to load '{}': No such file or directory", c.archive),
                    1,
                ));
            }
            if !c.create {
                let text = format!("creating {}", c.archive);
                r.warning(&text);
            }
            operate(r, c, None)
        }
    }
}

fn operate(r: &mut Run<'_>, c: &mut Command, old: Option<Archive>) -> Result<(), Stop> {
    match c.op {
        Operation::Print | Operation::Table | Operation::Extract => {
            let a = old.ok_or(Stop(1))?;
            read_operation(r, c, &a)
        }
        Operation::Index => {
            let a = old.ok_or(Stop(1))?;
            if a.has_index {
                return Ok(());
            }
            if a.thin {
                c.thin = true;
            }
            write_operation(r, c, Some(a), None)
        }
        _ => write_operation(r, c, old, None),
    }
}

/// A member's data (a thin one's from its file, `getBuffer`).
fn member_data(r: &Run<'_>, c: &Command, a: &Archive, m: &Member) -> std::io::Result<Bytes> {
    if !a.thin {
        let (start, len) = a.range(m);
        return Ok(Bytes {
            map: Arc::clone(&a.map),
            start,
            len,
        });
    }
    let path = full_name(&c.archive, &m.name);
    run::map(&r.env.path(&path)).map(Bytes::all)
}

/// A thin member's path (`getFullName`): its name against the archive's
/// directory, unless absolute.
fn full_name(archive: &str, name: &str) -> String {
    if Path::new(name).is_absolute() {
        return name.to_string();
    }
    match Path::new(archive)
        .parent()
        .map(|p| p.to_string_lossy().into_owned())
    {
        Some(p) if !p.is_empty() => format!("{p}/{name}"),
        _ => name.to_string(),
    }
}

/// `performReadOperation`.
fn read_operation(r: &mut Run<'_>, c: &Command, a: &Archive) -> Result<(), Stop> {
    if c.op == Operation::Extract && a.thin {
        return Err(r.fail("extracting from a thin archive is not supported", 1));
    }
    let mut wanted: Vec<String> = c.members.clone();
    let filter = !wanted.is_empty();
    let mut counts: BTreeMap<String, u64> = BTreeMap::new();
    let tz = r.env.var("TZ").map(str::to_string);
    for m in &a.members {
        if filter {
            let Some(i) = wanted.iter().position(|p| same(c, &m.name, p)) else {
                continue;
            };
            if let Some(count) = c.count {
                let k = normalize(c, &wanted[i]).to_string();
                let n = counts.entry(k).or_default();
                *n += 1;
                if *n != count {
                    continue;
                }
            }
            wanted.remove(i);
        }
        match c.op {
            Operation::Print => {
                if c.verbose {
                    r.stdout
                        .extend_from_slice(format!("Printing {}\n", m.name).as_bytes());
                }
                let b = member_data(r, c, a, m).map_err(|e| r.fail(&run::io_text(&e), 1))?;
                r.stdout.extend_from_slice(b.slice());
            }
            Operation::Table => table_line(r, c, a, m, tz.as_deref())?,
            _ => extract(r, c, a, m)?,
        }
    }
    if let Some(e) = &a.error {
        return Err(r.fail(e, 1));
    }
    if wanted.is_empty() {
        return Ok(());
    }
    for n in wanted {
        r.error(&format!("'{n}' was not found"));
    }
    Err(Stop(1))
}

/// A header field that must be all digits in `radix` (`getAsInteger`).
fn number(field: &str, radix: u32) -> Option<u64> {
    if field.is_empty() {
        return None;
    }
    u64::from_str_radix(field, radix)
        .ok()
        .filter(|_| field.bytes().all(|b| b.is_ascii_digit()))
}

/// The message for a header field that isn't a number.
fn field_error(what: &str, kind: &str, field: &str, at: u64) -> String {
    format!(
        "truncated or malformed archive (characters in {what} field in archive member header are not all {kind} numbers: '{field}' for the archive member header at offset {at})"
    )
}

/// `doDisplayTable`: what's known of the line is printed before a field
/// that can't be read stops the run (C65).
fn table_line(
    r: &mut Run<'_>,
    c: &Command,
    a: &Archive,
    m: &Member,
    tz: Option<&str>,
) -> Result<(), Stop> {
    if c.verbose {
        let mode = number(&m.mode, 8)
            .ok_or_else(|| r.fail(&field_error("AccessMode", "octal", &m.mode, m.header), 1))?;
        let mode = u32::try_from(mode & 0o777).unwrap_or(0);
        r.stdout
            .extend_from_slice(listing::llvm_mode(mode).as_bytes());
        let id = |r: &mut Run<'_>, f: &str, what: &str| -> Result<u64, Stop> {
            if f.is_empty() {
                return Ok(0);
            }
            number(f, 10).ok_or_else(|| r.fail(&field_error(what, "decimal", f, m.header), 1))
        };
        let uid = id(r, &m.uid, "UID")?;
        r.stdout.extend_from_slice(format!(" {uid}").as_bytes());
        let gid = id(r, &m.gid, "GID")?;
        r.stdout.extend_from_slice(format!("/{gid}").as_bytes());
        r.stdout
            .extend_from_slice(format!(" {:>6}", m.size).as_bytes());
        let date = number(&m.date, 10).ok_or_else(|| {
            r.fail(
                &field_error("LastModified", "decimal", &m.date, m.header),
                1,
            )
        })?;
        let date = i64::try_from(date).unwrap_or(i64::MAX);
        let shown = listing::date(date, tz, Call::LocaltimeR);
        r.stdout.extend_from_slice(format!(" {shown} ").as_bytes());
    }
    let mut line = String::new();
    if a.thin {
        if !Path::new(&m.name).is_absolute()
            && let Some(dir) = Path::new(&c.archive).parent()
            && !dir.as_os_str().is_empty()
        {
            line.push_str(&dir.to_string_lossy().replace('\\', "/"));
            line.push('/');
        }
        line.push_str(&m.name);
    } else {
        line.push_str(&m.name);
        if c.offsets {
            line.push_str(&format!(" 0x{:x}", m.data_offset));
        }
    }
    line.push('\n');
    r.stdout.extend_from_slice(line.as_bytes());
    Ok(())
}

/// `doExtract`.
fn extract(r: &mut Run<'_>, c: &Command, a: &Archive, m: &Member) -> Result<(), Stop> {
    let mode = number(&m.mode, 8)
        .ok_or_else(|| r.fail(&field_error("AccessMode", "octal", &m.mode, m.header), 1))?;
    let file = run::base_name(&m.name);
    let shown = match &c.output {
        None => file.to_string(),
        Some(d) => format!("{d}/{file}"),
    };
    if c.verbose {
        r.stdout
            .extend_from_slice(format!("x - {shown}\n").as_bytes());
    }
    let path = r.env.path(&shown);
    let mut o = std::fs::OpenOptions::new();
    o.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        o.mode(u32::try_from(mode & 0o7777).unwrap_or(0o644));
    }
    let mut f = o
        .open(&path)
        .map_err(|e| r.fail(&format!("{}: {}", m.name, run::io_text(&e)), 1))?;
    use std::io::Write;
    f.write_all(a.data(m))
        .map_err(|e| r.fail(&format!("{}: {}", m.name, run::io_text(&e)), 1))?;
    drop(f);
    if c.original_dates {
        let t = number(&m.date, 10).ok_or_else(|| {
            r.fail(
                &field_error("LastModified", "decimal", &m.date, m.header),
                1,
            )
        })?;
        super::gnu::set_mtime(&path, i64::try_from(t).unwrap_or(i64::MAX));
    }
    #[cfg(not(unix))]
    let _ = mode;
    Ok(())
}

/// A new member from a file (`getArchiveMember`): its base name (in a thin
/// archive, its path from the archive's directory), and its fields.
fn file_member(r: &mut Run<'_>, c: &Command, file: &str) -> Result<Item, Stop> {
    if file.is_empty() {
        // (No context to name: `failIfError`'s message alone, C4.)
        return Err(r.fail("No such file or directory", 1));
    }
    let path = r.env.path(file);
    let fail =
        |r: &mut Run<'_>, e: &std::io::Error| r.fail(&format!("{file}: {}", run::io_text(e)), 1);
    let meta = std::fs::metadata(&path).map_err(|e| fail(r, &e))?;
    if meta.is_dir() {
        return Err(r.fail(&format!("{file}: Is a directory"), 1));
    }
    let map = run::map(&path).map_err(|e| fail(r, &e))?;
    let name = if !c.thin {
        run::base_name(file).to_string()
    } else if Path::new(file).is_absolute() {
        file.replace('\\', "/")
    } else {
        run::relative_to_archive(&r.env.cwd, &c.archive, file)
    };
    Ok(Item {
        name,
        origin: None,
        fields: run::new_fields(r, &meta, c.is_deterministic()),
        size: map.as_slice().len() as u64,
        bytes: Some(Bytes::all(map)),
        folded: None,
    })
}

/// Reads a library (`readLibrary`).
fn library(r: &mut Run<'_>, file: &str) -> Result<Archive, Stop> {
    let map = run::map(&r.env.path(file)).map_err(|e| {
        r.fail(
            &format!("could not open library {file}: {}", run::io_text(&e)),
            1,
        )
    })?;
    read::llvm(map).map_err(|e| {
        let m = match e {
            Refusal::NotArchive => "The file was not recognized as a valid object file".to_string(),
            Refusal::Malformed(m) => m,
        };
        r.fail(&format!("could not parse library: {m}"), 1)
    })
}

/// An old member to keep (`getOldMember`, and `addChildMember`'s renaming
/// in a thin archive): deterministic mode resets its fields (C79).
fn child_item(
    r: &mut Run<'_>,
    c: &Command,
    lib: &str,
    a: &Archive,
    m: &Member,
    flatten: bool,
) -> Result<Item, Stop> {
    let bytes = member_data(r, c, a, m).ok();
    let fields = if c.is_deterministic() {
        run::deterministic_fields()
    } else {
        // (Read back as numbers, written as they would be.)
        let n = |f: &str| f.parse::<u64>().unwrap_or(0);
        let mode = u64::from_str_radix(&m.mode, 8).unwrap_or(0o644);
        run::fields(
            &m.date,
            &(n(&m.uid) % 1_000_000).to_string(),
            &(n(&m.gid) % 1_000_000).to_string(),
            &format!("{mode:o}"),
        )
    };
    let mut name = m.name.clone();
    if c.thin && flatten {
        name = if Path::new(&m.name).is_absolute() {
            m.name.replace('\\', "/")
        } else {
            let full = full_name(lib, &m.name);
            run::relative_to_archive(&r.env.cwd, &c.archive, &full)
        };
    }
    let size = bytes.as_ref().map_or(m.size, |b| b.len as u64);
    Ok(Item {
        name,
        origin: None,
        fields,
        size: if a.thin { m.size } else { size },
        bytes,
        folded: None,
    })
}

/// How deep archives are flattened into archives: a thin archive that is
/// its own member (or another's that is its member, ...) would otherwise be
/// flattened forever.
const MAX_NESTING: usize = 64;

/// `addChildMember`: an archive's member kept, or (flattening) a member
/// that is itself an archive's members.
fn add_child(
    r: &mut Run<'_>,
    c: &Command,
    out: &mut Vec<Item>,
    lib: &str,
    a: &Archive,
    m: &Member,
    flatten: bool,
) -> Result<(), Stop> {
    add_nested_child(r, c, out, lib, a, m, flatten, 0)
}

/// [`add_child`] for a member of an archive flattened `depth` archives
/// deep.
#[allow(clippy::too_many_arguments)]
fn add_nested_child(
    r: &mut Run<'_>,
    c: &Command,
    out: &mut Vec<Item>,
    lib: &str,
    a: &Archive,
    m: &Member,
    flatten: bool,
    depth: usize,
) -> Result<(), Stop> {
    let item = child_item(r, c, lib, a, m, flatten)?;
    if flatten && item.data().starts_with(MAGIC) || flatten && item.data().starts_with(THIN_MAGIC) {
        let full = full_name(lib, &m.name);
        if depth >= MAX_NESTING {
            return Err(r.fail(
                &format!("{full}: archives nested more than {MAX_NESTING} deep"),
                1,
            ));
        }
        let inner = library(r, &full)?;
        if !c.thin || inner.thin {
            for x in &inner.members {
                add_nested_child(r, c, out, &full, &inner, x, c.thin, depth + 1)?;
            }
            return Ok(());
        }
    }
    out.push(item);
    Ok(())
}

/// `addMember`: a file, or (flattening) an archive's members.
fn add_file(
    r: &mut Run<'_>,
    c: &Command,
    out: &mut Vec<Item>,
    file: &str,
    flatten: bool,
) -> Result<(), Stop> {
    let item = file_member(r, c, file)?;
    let d = item.data();
    if flatten && (d.starts_with(MAGIC) || d.starts_with(THIN_MAGIC)) {
        let lib = library(r, file)?;
        if !c.thin || lib.thin {
            for m in &lib.members {
                add_child(r, c, out, file, &lib, m, c.thin)?;
            }
            return Ok(());
        }
    }
    out.push(item);
    Ok(())
}

/// `computeInsertAction`'s answers.
enum Action {
    AddOld,
    AddNew,
    Delete,
    MoveOld,
    MoveNew,
}

/// `computeNewArchiveMembers`.
fn new_members(r: &mut Run<'_>, c: &Command, old: Option<&Archive>) -> Result<Vec<Item>, Stop> {
    let mut ret: Vec<Item> = Vec::new();
    let mut moved: Vec<Item> = Vec::new();
    let mut insert: Option<usize> = None;
    let mut members: Vec<String> = c.members.clone();
    let relpos = c.relpos.clone().unwrap_or_default();
    if let Some(a) = old {
        let mut counts: BTreeMap<String, u64> = BTreeMap::new();
        for m in &a.members {
            let pos = ret.len();
            if same(c, &m.name, &relpos) && c.relpos.is_some() {
                insert = Some(if c.place == Some(Place::Before) {
                    pos
                } else {
                    pos + 1
                });
            }
            let mut at: Option<usize> = None;
            let action = if c.op == Operation::Quick || members.is_empty() {
                Action::AddOld
            } else {
                let mut key = String::new();
                let found = members.iter().position(|p| {
                    let matched = if c.thin && !Path::new(p).is_absolute() {
                        run::relative_to_archive(&r.env.cwd, &c.archive, p)
                    } else {
                        p.clone()
                    };
                    if !same(c, &m.name, &matched) {
                        return false;
                    }
                    key = normalize(c, &matched).to_string();
                    true
                });
                match found {
                    None => Action::AddOld,
                    Some(i) => {
                        at = Some(i);
                        match c.op {
                            Operation::Delete => {
                                let n = counts.entry(key).or_default();
                                *n += 1;
                                if c.count.is_some_and(|count| *n != count) {
                                    Action::AddOld
                                } else {
                                    Action::Delete
                                }
                            }
                            Operation::Move => Action::MoveOld,
                            _ if !c.update => {
                                if relpos.is_empty() {
                                    Action::AddNew
                                } else {
                                    Action::MoveNew
                                }
                            }
                            _ => {
                                let file = &members[i];
                                let meta = std::fs::metadata(r.env.path(file)).map_err(|e| {
                                    r.fail(&format!("{file}: {}", run::io_text(&e)), 1)
                                })?;
                                let file_time = run::Stat::of(&meta).mtime;
                                let member_time = number(&m.date, 10).ok_or_else(|| {
                                    r.fail(
                                        &field_error("LastModified", "decimal", &m.date, m.header),
                                        1,
                                    )
                                })?;
                                let older =
                                    file_time < i64::try_from(member_time).unwrap_or(i64::MAX);
                                match (older, relpos.is_empty()) {
                                    (true, true) => Action::AddOld,
                                    (true, false) => Action::MoveOld,
                                    (false, true) => Action::AddNew,
                                    (false, false) => Action::MoveNew,
                                }
                            }
                        }
                    }
                }
            };
            let lib = c.archive.clone();
            match action {
                Action::AddOld => add_child(r, c, &mut ret, &lib, a, m, c.thin)?,
                Action::AddNew => {
                    let f = members[at.unwrap_or(0)].clone();
                    let item = file_member(r, c, &f)?;
                    ret.push(item);
                }
                Action::Delete => {}
                Action::MoveOld => add_child(r, c, &mut moved, &lib, a, m, c.thin)?,
                Action::MoveNew => {
                    let f = members[at.unwrap_or(0)].clone();
                    let item = file_member(r, c, &f)?;
                    moved.push(item);
                }
            }
            if let Some(i) = at
                && c.count.is_none()
            {
                members.remove(i);
            }
        }
    }
    if c.op == Operation::Delete {
        return Ok(ret);
    }
    if c.relpos.is_some() && insert.is_none() {
        return Err(r.fail("insertion point not found", 1));
    }
    let at = insert.unwrap_or(ret.len()).min(ret.len());
    ret.splice(at..at, moved);
    if c.add_library {
        for f in &members {
            add_file(r, c, &mut ret, f, true)?;
        }
        return Ok(ret);
    }
    let mut new = Vec::new();
    for f in &members {
        add_file(r, c, &mut new, f, c.thin)?;
    }
    ret.splice(at..at, new);
    Ok(ret)
}

/// The dialect a member's kind gives (`detectKindFromObject`; the host's,
/// GNU, for others).
fn detect(item: &Item) -> Dialect {
    symbols::llvm_default_dialect(item.data()).unwrap_or(Dialect::Gnu)
}

/// `performWriteOperation`.
pub fn write_operation(
    r: &mut Run<'_>,
    c: &mut Command,
    old: Option<Archive>,
    given: Option<Vec<Item>>,
) -> Result<(), Stop> {
    if let Some(a) = &old {
        if c.thin && !a.thin {
            return Err(r.fail("cannot convert a regular archive to a thin one", 1));
        }
        if a.thin {
            c.thin = true;
        }
    }
    let members = match given {
        Some(m) => m,
        None => new_members(r, c, old.as_ref())?,
    };
    let dialect = match c.format {
        Format::Default => {
            if c.thin {
                Dialect::Gnu
            } else if let Some(a) = &old {
                let kind = a.dialect;
                let alternative = match kind {
                    Dialect::Bsd => Some(Dialect::Darwin),
                    Dialect::Gnu if !a.has_index => Some(Dialect::Coff),
                    _ => None,
                };
                match (alternative, members.first()) {
                    (Some(alt), Some(first)) if detect(first) == alt => alt,
                    _ => kind,
                }
            } else {
                members.first().map_or(Dialect::Gnu, detect)
            }
        }
        Format::Gnu => Dialect::Gnu,
        Format::Coff => Dialect::Coff,
        Format::Bsd | Format::Darwin | Format::BigArchive | Format::Zos if c.thin => {
            return Err(r.fail("only the gnu format has a thin mode", 1));
        }
        Format::Bsd => Dialect::Bsd,
        Format::Darwin => Dialect::Darwin,
        Format::BigArchive | Format::Zos => {
            return Err(r.fail("turbonop-lib doesn't write AIX big or z/OS archives", 1));
        }
    };
    let plan = Plan {
        members,
        thin: c.thin,
        dialect,
        symtab: c.writes_index(),
        deterministic: c.is_deterministic(),
    };
    drop(old);
    run::write_plan(r, &c.archive, plan).map_err(|run::Fatal(t)| {
        r.line(&t);
        Stop(1)
    })
}

/// `addMember` for MRI (`ADDMOD`): the file, with `ADDMOD`'s errors.
pub fn mri_add_file(
    r: &mut Run<'_>,
    c: &Command,
    out: &mut Vec<Item>,
    file: &str,
) -> Result<(), Stop> {
    add_file(r, c, out, file, false)
}

/// MRI's `ADDLIB`: a library's members (`addChildMember`).
pub fn mri_add_library(
    r: &mut Run<'_>,
    c: &Command,
    out: &mut Vec<Item>,
    file: &str,
) -> Result<(), Stop> {
    let lib = library(r, file)?;
    if c.thin && !lib.thin {
        return Err(r.fail(
            "cannot add a regular archive's contents to a thin archive",
            1,
        ));
    }
    for m in &lib.members {
        add_child(r, c, out, file, &lib, m, c.thin)?;
    }
    Ok(())
}

/// MRI's `DELETE`.
pub fn mri_delete(c: &Command, members: &mut Vec<Item>, name: &str) {
    members.retain(|m| !same(c, &m.name, name));
}

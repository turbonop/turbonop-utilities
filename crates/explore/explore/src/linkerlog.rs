//! What a linker's log says of a link: which library members it linked and
//! why, what it discarded, and what it folded (see [`turbonop_linkerlog`]).

use std::collections::{HashMap, HashSet};
use std::path::Path;

use serde::Serialize;
use turbonop_linkerlog::LinkerLog;
use turbonop_program_model::Size;

use crate::{Error, Session};

/// What is asked of a log.
#[derive(Clone, Debug)]
pub struct Request<'a> {
    /// The log.
    pub log: &'a Path,
    /// What of it.
    pub question: Question<'a>,
    /// How many of each thing to list, at most.
    pub limit: usize,
}

/// What of a log is asked.
#[derive(Clone, Copy, Debug)]
pub enum Question<'a> {
    /// What it says, in short.
    Summary,
    /// Why one input was linked.
    Why(&'a str),
    /// What changed since the link of another log.
    Since(&'a Path),
    /// The library members in an image, the largest first, and why each
    /// was linked.
    Members {
        /// The image.
        image: &'a Path,
        /// Its debug information (`None`: what is found for it).
        debug: Option<&'a Path>,
    },
}

/// The answer to each [`Question`]. It serializes as what it holds.
#[derive(Clone, Debug, Serialize)]
#[serde(untagged)]
pub enum Response {
    /// To [`Question::Summary`].
    Summary(Summary),
    /// To [`Question::Why`].
    Why(Why),
    /// To [`Question::Since`].
    Changes(Changes),
    /// To [`Question::Members`].
    Members(Members),
}

/// A log, in short.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Summary {
    /// How many inputs were linked, as far as it lists them (a Unix
    /// linker's doesn't).
    pub linked_count: usize,
    /// How many libraries members were loaded from.
    pub library_count: usize,
    /// Those, the most first (as many as were asked for).
    pub libraries: Vec<Library>,
    /// How many functions, data, or sections were discarded as unused.
    pub discarded_count: usize,
    /// Those (as many as were asked for).
    pub discarded_symbols: Vec<Discarded>,
    /// How many functions others were folded into.
    pub fold_count: usize,
    /// How many were folded into them.
    pub folded_count: usize,
    /// The libraries searched in vain.
    pub unused_libraries: Vec<String>,
    /// How many symbols the linker was asked why they are live.
    pub live_count: usize,
    /// Why they are (of as many as were asked for).
    pub live: Vec<Live>,
}

/// A library members were loaded from.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Library {
    /// The library.
    pub library: String,
    /// How many of its members were loaded.
    pub member_count: usize,
}

/// What was discarded as unused.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Discarded {
    /// The input it was in.
    pub input: String,
    /// Its name (a section's, in a Unix linker's log).
    pub symbol: String,
}

/// Why a symbol is live.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Live {
    /// The symbol.
    pub symbol: String,
    /// What refers to it, what refers to that, and so on.
    pub chain: Vec<String>,
}

/// Why an input was linked.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Why {
    /// The input.
    pub input: String,
    /// Whether the log lists it as linked. (If it does and there are no
    /// steps, it was given on the command line, or the log doesn't say.)
    pub linked: bool,
    /// The steps from it back to an input on the command line.
    pub chain: Vec<Step>,
}

/// One step of why an input was linked.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Step {
    /// The input.
    pub input: String,
    /// The symbol it was loaded for.
    pub symbol: String,
    /// The inputs that refer to that (none: the linker itself does).
    pub referenced_in: Vec<String>,
}

/// What changed between two links.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Changes {
    /// How many library members are linked now and not before.
    pub added_count: usize,
    /// Those, and why (as many as were asked for).
    pub added: Vec<Why>,
    /// How many are no longer linked.
    pub removed_count: usize,
    /// Those (as many as were asked for).
    pub removed: Vec<String>,
    /// How many inputs were linked before.
    pub old_linked_count: usize,
    /// And now.
    pub new_linked_count: usize,
    /// How many functions, data, or sections were discarded as unused.
    pub old_discarded_count: usize,
    /// And now.
    pub new_discarded_count: usize,
    /// How many were folded into others.
    pub old_folded_count: usize,
    /// And now.
    pub new_folded_count: usize,
}

/// The library members in an image.
#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Members {
    /// How many there are (the request limits those listed).
    pub member_count: usize,
    /// The largest.
    pub members: Vec<Member>,
}

/// A library member in an image.
#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Member {
    /// Its name: `lib(member)`.
    pub member: String,
    /// Its bytes in the file.
    pub file: u64,
    /// Its bytes in memory.
    pub vm: u64,
    /// Whether the log lists it as linked (see [`Why::linked`]).
    pub linked: bool,
    /// Why it was linked.
    pub chain: Vec<Step>,
}

/// Answers `request`.
///
/// # Errors
///
/// If a log or the image can't be read, or `session` was cancelled.
pub fn compute(session: &Session, request: &Request<'_>) -> Result<Response, Error> {
    session.check()?;
    let log = read_log(request.log)?;
    let limit = request.limit;
    Ok(match request.question {
        Question::Summary => Response::Summary(summary(&log, limit)),
        Question::Why(input) => Response::Why(why(&log, input)),
        Question::Since(base) => Response::Changes(changes(&log, &read_log(base)?, limit)),
        Question::Members { image, debug } => {
            Response::Members(largest_members(session, &log, image, debug, limit)?)
        }
    })
}

/// Reads a log as text (UTF-8, or the linker's code page, lossily).
fn read_log(path: &Path) -> Result<LinkerLog, Error> {
    let bytes = std::fs::read(path).map_err(|error| turbonop_program::Error::Io {
        path: path.to_path_buf(),
        error,
    })?;
    // (UTF-16 logs, from PowerShell's redirection, start with a BOM.)
    let text = if bytes.starts_with(&[0xFF, 0xFE]) {
        let units: Vec<u16> = bytes[2..]
            .as_chunks::<2>()
            .0
            .iter()
            .map(|c| u16::from_le_bytes(*c))
            .collect();
        String::from_utf16_lossy(&units)
    } else {
        String::from_utf8_lossy(&bytes).into_owned()
    };
    let log = turbonop_linkerlog::parse(&text);
    // (An empty log is one: a Unix linker asked what it discarded says
    // nothing if that is nothing.)
    if log == LinkerLog::default() && !text.trim().is_empty() {
        return Err(Error::NotFound(format!(
            "{}: not a linker's log, or it says nothing of what was linked (link.exe writes one \
             with /VERBOSE; see hexcavator help linkerlog for other linkers)",
            path.display()
        )));
    }
    Ok(log)
}

fn summary(log: &LinkerLog, limit: usize) -> Summary {
    let libraries = log.members_by_library();
    Summary {
        linked_count: log.linked.len(),
        library_count: libraries.len(),
        libraries: libraries
            .into_iter()
            .take(limit)
            .map(|(library, members)| Library {
                library: library.to_string(),
                member_count: members.len(),
            })
            .collect(),
        discarded_count: log.discarded.len(),
        discarded_symbols: log
            .discarded
            .iter()
            .take(limit)
            .map(|d| Discarded {
                input: d.input.clone(),
                symbol: d.symbol.name.clone(),
            })
            .collect(),
        fold_count: log.folds.len(),
        folded_count: folded(log),
        unused_libraries: log.unused_libraries.clone(),
        live_count: log.live.len(),
        live: log
            .live
            .iter()
            .take(limit)
            .map(|l| Live {
                symbol: l.symbol.clone(),
                chain: l.chain.clone(),
            })
            .collect(),
    }
}

/// How many functions and data were folded into others.
fn folded(log: &LinkerLog) -> usize {
    log.folds.iter().map(|f| f.replaced.len()).sum()
}

fn why(log: &LinkerLog, input: &str) -> Why {
    Why {
        input: input.to_string(),
        linked: log.linked.iter().any(|l| l.eq_ignore_ascii_case(input)),
        chain: log
            .why(input)
            .into_iter()
            .map(|r| Step {
                input: r.input.to_string(),
                symbol: r.symbol.shown().to_string(),
                referenced_in: r.referenced_in.to_vec(),
            })
            .collect(),
    }
}

fn changes(log: &LinkerLog, base: &LinkerLog, limit: usize) -> Changes {
    let (added, removed) = member_changes(log, base);
    Changes {
        added_count: added.len(),
        added: added.iter().take(limit).map(|m| why(log, m)).collect(),
        removed_count: removed.len(),
        removed: removed
            .iter()
            .take(limit)
            .map(ToString::to_string)
            .collect(),
        old_linked_count: base.linked.len(),
        new_linked_count: log.linked.len(),
        old_discarded_count: base.discarded.len(),
        new_discarded_count: log.discarded.len(),
        old_folded_count: folded(base),
        new_folded_count: folded(log),
    }
}

/// The members linked in `new` and not `old`, and in `old` and not
/// `new` (case-insensitively), in log order.
fn member_changes<'a>(new: &'a LinkerLog, old: &'a LinkerLog) -> (Vec<&'a str>, Vec<&'a str>) {
    let members = |log: &'a LinkerLog| -> Vec<&'a str> {
        let mut seen = HashSet::new();
        log.loads
            .iter()
            .filter_map(|l| l.loaded.as_deref())
            .filter(|m| seen.insert(m.to_ascii_lowercase()))
            .collect()
    };
    let (n, o) = (members(new), members(old));
    let lower =
        |v: &[&str]| -> HashSet<String> { v.iter().map(|m| m.to_ascii_lowercase()).collect() };
    let (ln, lo) = (lower(&n), lower(&o));
    (
        n.into_iter()
            .filter(|m| !lo.contains(&m.to_ascii_lowercase()))
            .collect(),
        o.into_iter()
            .filter(|m| !ln.contains(&m.to_ascii_lowercase()))
            .collect(),
    )
}

/// The file name of a path.
fn file_name(path: &str) -> &str {
    path.rsplit(['\\', '/']).next().unwrap_or(path)
}

/// The library members a log names (`lib(member)`), by their members'
/// stems (`foo` of `foo.o`, `foo.cpp.o`, `foo.obj`).
struct MembersByStem<'a> {
    by_stem: HashMap<String, Vec<&'a str>>,
}

impl<'a> MembersByStem<'a> {
    fn of(log: &'a LinkerLog) -> Self {
        let mut by_stem: HashMap<String, Vec<&'a str>> = HashMap::new();
        let named = log
            .linked
            .iter()
            .map(String::as_str)
            .chain(log.loads.iter().filter_map(|l| l.loaded.as_deref()));
        for m in named {
            let Some(member) = m.strip_suffix(')').and_then(|m| m.split_once('(')) else {
                continue;
            };
            let list = by_stem.entry(stem(member.1)).or_default();
            if !list.contains(&m) {
                list.push(m);
            }
        }
        Self { by_stem }
    }

    /// The member compiled from the compile unit named `unit` (its source
    /// file, as DWARF names it), if just one has its stem.
    fn of_unit(&self, unit: &str) -> Option<&'a str> {
        match self.by_stem.get(&stem(unit))?.as_slice() {
            [one] => Some(one),
            _ => None,
        }
    }
}

/// A file's name without its directory or any extension, lowercase.
fn stem(path: &str) -> String {
    let name = file_name(path);
    name.split('.').next().unwrap_or(name).to_ascii_lowercase()
}

/// The library members in `image` by size, each with why it was linked.
fn largest_members(
    session: &Session,
    log: &LinkerLog,
    image: &Path,
    debug: Option<&Path>,
    limit: usize,
) -> Result<Members, Error> {
    // (Of any format, with its debug information, as every question opens
    // one.)
    let opened = session.open(image, debug)?;
    let program = opened.program()?;
    let model = program.model()?;
    let named = MembersByStem::of(log);
    // Compilands as the linker names library members: `lib(member)`.
    let totals = model.totals(|p| Some(p.compiland));
    let mut sizes: HashMap<String, Size> = HashMap::new();
    for (&c, t) in &totals {
        let comp = &model.compilands[c as usize];
        let lib = &model.libraries[comp.library as usize].name;
        let member = if lib.is_empty() || lib.eq_ignore_ascii_case(&comp.name) {
            // (DWARF doesn't say which archive a compile unit came from: the
            // member the log names for it, if just one is named so.)
            match named.of_unit(&comp.name) {
                Some(m) => m.to_string(),
                None => continue,
            }
        } else {
            format!("{}({})", file_name(lib), file_name(&comp.name))
        };
        let s = sizes.entry(member).or_default();
        s.file += t.size.file;
        s.vm += t.size.vm;
    }
    let mut rows: Vec<(String, Size)> = sizes.into_iter().collect();
    rows.sort_by(|a, b| {
        b.1.file
            .max(b.1.vm)
            .cmp(&a.1.file.max(a.1.vm))
            .then_with(|| a.0.cmp(&b.0))
    });
    session.check()?;
    Ok(Members {
        member_count: rows.len(),
        members: rows
            .into_iter()
            .take(limit)
            .map(|(member, size)| {
                let Why { linked, chain, .. } = why(log, &member);
                Member {
                    member,
                    file: size.file,
                    vm: size.vm,
                    linked,
                    chain,
                }
            })
            .collect(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn what_changed() {
        let old = turbonop_linkerlog::parse(
            "Searching libraries\n    Searching a.lib:\n      Found x\n        Referenced in main.obj\n        Loaded a.lib(x.obj)\n      Found y\n        Referenced in main.obj\n        Loaded a.lib(y.obj)\n",
        );
        let new = turbonop_linkerlog::parse(
            "Searching libraries\n    Searching a.lib:\n      Found x\n        Referenced in main.obj\n        Loaded A.LIB(X.OBJ)\n      Found z\n        Referenced in main.obj\n        Loaded a.lib(z.obj)\n",
        );
        let changes = changes(&new, &old, 9);
        let [added] = changes.added.as_slice() else {
            panic!("{changes:?}");
        };
        assert_eq!(added.input, "a.lib(z.obj)");
        assert_eq!(added.chain[0].symbol, "z");
        assert_eq!(added.chain[0].referenced_in, ["main.obj"]);
        assert_eq!(changes.removed, ["a.lib(y.obj)"]);
    }
}

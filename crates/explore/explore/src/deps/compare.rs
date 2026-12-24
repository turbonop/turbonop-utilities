//! Two graphs compared: this machine's and another's (saved there), or two
//! builds'. What modules only one has; which are another file, or another
//! version, by the same name; which imports are newly missing, or no longer;
//! and what protections and needs changed.

use std::collections::{HashMap, HashSet};

use serde::Serialize;
use turbonop_deps::{Built, DepKind, Facts, Graph, Import, ImportStatus, Module, Need, Status};
use turbonop_image::Format;

use super::form::{import_status, text};
use super::{Outcome, Request, Response, compute};
use crate::{Error, Session};

/// What differs between two graphs.
#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Comparison {
    /// The first.
    pub before: Side,
    /// The second.
    pub after: Side,
    /// Whether anything below does.
    pub differs: bool,
    /// The modules that only the first has.
    pub removed: Vec<Lone>,
    /// The modules that only the second has.
    pub added: Vec<Lone>,
    /// Those both have, that aren't the same.
    pub changed: Vec<Changed>,
    /// The imports missing after, and not before.
    pub newly_missing: Vec<Symbol>,
    /// The imports missing before, and not after.
    pub no_longer_missing: Vec<Symbol>,
    /// The process's protections whose verdict changed.
    pub protections: Vec<ProcessChange>,
    /// What it needs of its system, that changed.
    pub requirements: Vec<ProcessChange>,
    /// What couldn't be compared.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub notes: Vec<String>,
}

/// One of the graphs.
#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Side {
    /// The image, or the saved graph, as it was given.
    pub path: String,
    /// The image's name.
    pub name: String,
    /// What the system is whose libraries were looked for.
    pub system_name: Option<String>,
    /// The root of that system.
    pub sysroot: Option<String>,
    /// Whether it is a saved graph.
    pub saved: bool,
    /// Whether the image loads: `loads`, `fails`, `unknown`.
    pub outcome: &'static str,
    /// That, in a sentence.
    pub conclusion: String,
    /// How many modules it has, the image too.
    pub module_count: usize,
}

/// A module that one graph has.
#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Lone {
    /// Its name.
    pub name: String,
    /// Where it is, or what became of it.
    pub place: String,
    /// Its version, if its file says.
    pub version: Option<String>,
    /// How much the image needs it (`required`, `optional`, `later`).
    pub need: &'static str,
    /// The modules that load it.
    pub loaded_by: Vec<String>,
}

/// A module that both have.
#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Changed {
    /// Its name.
    pub name: String,
    /// What isn't the same.
    pub differences: Vec<Difference>,
}

/// One thing of it.
#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Difference {
    /// What differs: `place`, `architecture`, `version`, `linked`, `size`,
    /// `contents`, `need`.
    pub what: &'static str,
    /// In the first.
    pub old: String,
    /// In the second.
    pub new: String,
}

/// An import.
#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Symbol {
    /// The module that imports it.
    pub importer: String,
    /// The library it is to come from (none: from any).
    pub library: Option<String>,
    /// Its name (and its version), or `#ordinal`.
    pub name: String,
    /// Whether missing is no failure.
    pub weak: bool,
    /// Its status in the first. (None: that one doesn't import it, or, of an
    /// import from any library, found it: only those not found are listed.)
    pub old_status: Option<&'static str>,
    /// Its status in the second.
    pub new_status: Option<&'static str>,
}

/// A protection, or something the process needs, that changed.
#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ProcessChange {
    /// What names it, always the same.
    pub key: String,
    /// Its name for people.
    pub name: String,
    /// What the first has (none: it says nothing of it).
    pub old: Option<String>,
    /// What the second has.
    pub new: Option<String>,
    /// Why, of the first.
    pub old_why: Option<String>,
    /// Why, of the second.
    pub new_why: Option<String>,
}

/// Compares what `after` loads with what `before` does: images, or graphs
/// saved.
///
/// # Errors
///
/// As [`compute`]'s, of either.
pub fn compare(
    session: &Session,
    after: &Request<'_>,
    before: &Request<'_>,
) -> Result<Comparison, Error> {
    let of = |request: &Request<'_>| {
        // (Which file each is, is what is compared.)
        let request = Request {
            facts: true,
            ..request.clone()
        };
        let found = compute(session, &request)?;
        let side = Side {
            path: text(request.image),
            name: found.graph.modules[0].name.clone(),
            system_name: found.graph.system.name.clone(),
            sysroot: found.graph.sysroot.as_deref().map(text),
            saved: found.saved,
            outcome: Outcome::name(found.outcome()),
            conclusion: found.conclusion(),
            module_count: found.graph.modules.len(),
        };
        Ok::<_, Error>((found, side))
    };
    let (before, side_before) = of(before)?;
    let (after, side_after) = of(after)?;
    Ok(between(&before, side_before, &after, side_after))
}

/// A graph's modules, by what names them in both.
struct Keyed<'g> {
    graph: &'g Graph,
    needs: Vec<Need>,
    keys: Vec<Key>,
    by_key: HashMap<Key, usize>,
    /// What a path begins with that another machine has elsewhere.
    roots: Vec<(String, &'static str)>,
    any_case: bool,
}

/// An import, and who imports it.
struct Imported<'g> {
    import: &'g Import,
    /// The library it is to come from (none: from any).
    library: Option<&'g str>,
    /// Whether that isn't there.
    gone: bool,
    importer: usize,
}

/// A module's file's name (as its system compares names), and which of that
/// name it is.
type Key = (String, usize);

impl<'g> Keyed<'g> {
    fn new(graph: &'g Graph) -> Self {
        let any_case = graph.modules[0].format == Some(Format::Pe);
        let mut counts: HashMap<String, usize> = HashMap::new();
        let keys: Vec<Key> = graph
            .modules
            .iter()
            .enumerate()
            .map(|(i, m)| {
                // (The image is the image, whatever it is called.)
                if i == 0 {
                    return (String::new(), 0);
                }
                let name = m.name.rsplit(['/', '\\']).next().unwrap_or(&m.name);
                let name = if any_case {
                    name.to_lowercase()
                } else {
                    name.to_string()
                };
                let nth = counts.entry(name.clone()).or_default();
                *nth += 1;
                (name, *nth)
            })
            .collect();
        let slashes = |p: &std::path::Path| text(p).replace('\\', "/");
        let mut roots = Vec::new();
        if let Some(root) = &graph.sysroot {
            roots.push((slashes(root), "{system-root}"));
        }
        if let Some(path) = graph.modules[0].status.path()
            && let Some((directory, _)) = slashes(path).rsplit_once('/')
        {
            roots.push((directory.to_string(), "{program}"));
        }
        Keyed {
            graph,
            needs: graph.needs(),
            by_key: keys.iter().cloned().zip(0..).collect(),
            keys,
            roots,
            any_case,
        }
    }

    /// Where module `m` is: its path, the system's root and the program's
    /// directory by those names; or what became of it.
    fn place(&self, m: &Module) -> String {
        let path = |p: &std::path::Path| {
            let path = text(p).replace('\\', "/");
            for (root, name) in &self.roots {
                let root = root.trim_end_matches('/');
                let Some((start, rest)) = path.split_at_checked(root.len()) else {
                    continue;
                };
                let same = if self.any_case {
                    start.eq_ignore_ascii_case(root)
                } else {
                    start == root
                };
                if same && rest.starts_with('/') {
                    return format!("{name}{rest}");
                }
            }
            path
        };
        match &m.status {
            Status::Found { path: p, .. } => path(p),
            Status::Missing { .. } => "not found".into(),
            Status::WrongArch { path: p, arch } => format!("only for {arch}: {}", path(p)),
            Status::WrongVersion {
                path: p, version, ..
            } => format!("only as {version}: {}", path(p)),
            Status::Unreadable { path: p, why } => format!("unreadable ({why}): {}", path(p)),
            Status::ApiSet { host: None, known } => {
                if *known {
                    "an API set without a host".into()
                } else {
                    "an API set, not looked up".into()
                }
            }
            Status::ApiSet {
                host: Some(host), ..
            } => format!("an API set of {host}"),
            Status::ApiSetHostMissing { host, .. } => {
                format!("an API set whose host, {host}, isn't there")
            }
            Status::SharedCache => "in the dyld shared cache".into(),
            Status::Unsearched => "not searched for".into(),
            Status::Assembly { dir } => format!("an assembly: {}", path(dir)),
            Status::Framework { dir } => format!("a framework: {}", path(dir)),
            Status::Unknown { why } => format!("not known: {why}"),
            Status::Host => "the host's".into(),
        }
    }

    fn lone(&self, m: usize) -> Lone {
        let module = &self.graph.modules[m];
        Lone {
            name: module.name.clone(),
            place: self.place(module),
            version: module.facts.as_ref().and_then(|f| f.version.clone()),
            need: self.needs[m].name(),
            loaded_by: Vec::new(),
        }
    }

    /// The modules `other` doesn't have.
    fn without(&self, other: &Keyed<'_>) -> Vec<Lone> {
        let mut places = HashMap::new();
        let mut out = Vec::new();
        for (m, key) in self.keys.iter().enumerate() {
            if !other.by_key.contains_key(key) {
                places.insert(m, out.len());
                out.push(self.lone(m));
            }
        }
        for module in &self.graph.modules {
            let mut seen = HashSet::new();
            for d in &module.deps {
                if let Some(&at) = places.get(&d.module)
                    && seen.insert(d.module)
                {
                    out[at].loaded_by.push(module.name.clone());
                }
            }
        }
        out
    }

    /// Each import, by who imports what from which library.
    fn imports(&self) -> HashMap<(Key, String, String), Imported<'g>> {
        let mut out = HashMap::new();
        for (m, module) in self.graph.modules.iter().enumerate() {
            for d in &module.deps {
                let library = if self.any_case {
                    d.name.to_lowercase()
                } else {
                    d.name.clone()
                };
                for i in &d.imports {
                    let key = (self.keys[m].clone(), library.clone(), i.symbol());
                    let imported = Imported {
                        import: i,
                        library: Some(&d.name),
                        gone: self.graph.modules[d.module].status.is_problem(),
                        importer: m,
                    };
                    // (What is looked up by name too is imported.)
                    if d.kind == DepKind::RunTime {
                        out.entry(key).or_insert(imported);
                    } else {
                        out.insert(key, imported);
                    }
                }
            }
            for i in &module.unresolved {
                let key = (self.keys[m].clone(), String::new(), i.symbol());
                let imported = Imported {
                    import: i,
                    library: None,
                    gone: false,
                    importer: m,
                };
                out.insert(key, imported);
            }
        }
        out
    }

    /// The imports missing here that aren't in `other`; and how many weren't
    /// checked there, so that it isn't known.
    fn missing(&self, other: &Keyed<'_>, ours_is_after: bool) -> (Vec<Symbol>, usize) {
        let theirs = other.imports();
        let mut untold = 0;
        let mut found: Vec<(usize, Symbol)> = self
            .imports()
            .into_iter()
            .filter(|(_, i)| i.import.status.is_missing())
            .filter_map(|(key, ours)| {
                let there = theirs.get(&key);
                // (Of a library that isn't there at all: which that is, is said
                // of the library.)
                if there.is_some_and(|t| t.gone || t.import.status.is_missing()) {
                    return None;
                }
                let there = there.map(|t| &t.import.status);
                if matches!(
                    there,
                    Some(ImportStatus::Unchecked | ImportStatus::Unfollowed(_))
                ) {
                    untold += 1;
                    return None;
                }
                let (i, m, library) = (ours.import, ours.importer, ours.library);
                let ours = Some(import_status(&i.status));
                let there = there.map(import_status);
                let (old_status, new_status) = if ours_is_after {
                    (there, ours)
                } else {
                    (ours, there)
                };
                Some((
                    m,
                    Symbol {
                        importer: self.graph.modules[m].name.clone(),
                        library: library.map(str::to_string),
                        name: i.symbol(),
                        weak: i.weak,
                        old_status,
                        new_status,
                    },
                ))
            })
            .collect();
        found.sort_by(|(m, a), (n, b)| (m, &a.library, &a.name).cmp(&(n, &b.library, &b.name)));
        (found.into_iter().map(|(_, s)| s).collect(), untold)
    }
}

fn between(before: &Response, side_before: Side, after: &Response, side_after: Side) -> Comparison {
    let (b, a) = (Keyed::new(&before.graph), Keyed::new(&after.graph));
    let mut changed = Vec::new();
    let mut untold = 0;
    for (m, key) in a.keys.iter().enumerate() {
        let Some(&was) = b.by_key.get(key) else {
            continue;
        };
        let (old, new) = (&b.graph.modules[was], &a.graph.modules[m]);
        let mut differences = Vec::new();
        let mut differ = |what: &'static str, old: String, new: String| {
            if old != new {
                differences.push(Difference { what, old, new });
            }
        };
        let (from, to) = (b.place(old), a.place(new));
        let same_place = if a.any_case && b.any_case {
            from.eq_ignore_ascii_case(&to)
        } else {
            from == to
        };
        if !same_place && m != 0 {
            differ("place", from, to);
        }
        if let (Some(x), Some(y)) = (&old.arch, &new.arch) {
            differ("architecture", x.clone(), y.clone());
        }
        match (&old.facts, &new.facts) {
            (Some(x), Some(y)) => contents(x, y, &mut differ),
            _ if old.status.path().is_some() && new.status.path().is_some() => untold += 1,
            _ => {}
        }
        differ(
            "need",
            b.needs[was].name().to_string(),
            a.needs[m].name().to_string(),
        );
        if !differences.is_empty() {
            changed.push(Changed {
                name: new.name.clone(),
                differences,
            });
        }
    }
    let (newly_missing, unchecked_before) = a.missing(&b, true);
    let (no_longer_missing, unchecked_after) = b.missing(&a, false);
    let mut out = Comparison {
        removed: b.without(&a),
        added: a.without(&b),
        changed,
        newly_missing,
        no_longer_missing,
        protections: changes(&protections(&before.graph), &protections(&after.graph)),
        requirements: changes(&requirements(&before.graph), &requirements(&after.graph)),
        notes: Vec::new(),
        differs: side_before.outcome != side_after.outcome,
        before: side_before,
        after: side_after,
    };
    out.differs |= !(out.removed.is_empty()
        && out.added.is_empty()
        && out.changed.is_empty()
        && out.newly_missing.is_empty()
        && out.no_longer_missing.is_empty()
        && out.protections.is_empty()
        && out.requirements.is_empty());
    if untold > 0 {
        out.notes.push(format!(
            "whether {untold} of the modules both have are the same files isn't known: a graph \
             was saved without what their files say (deps --save has it)"
        ));
    }
    let unchecked = unchecked_before + unchecked_after;
    if unchecked > 0 {
        out.notes.push(format!(
            "{unchecked} of the imports missing in one weren't checked in the other: whether \
             they were missing there isn't known"
        ));
    }
    let by_name = |g: &Graph| g.modules.iter().any(|m| m.run_time.is_some());
    if by_name(&before.graph) != by_name(&after.graph) {
        out.notes.push(
            "only one of the two has what is loaded by name as the program runs (--dynamic): \
             what the other loads so isn't known"
                .into(),
        );
    }
    if before.graph.modules[0].format != after.graph.modules[0].format {
        out.notes
            .push("the two are of different formats: little can be the same".into());
    }
    out
}

/// What of two files, by what they say.
fn contents(x: &Facts, y: &Facts, differ: &mut impl FnMut(&'static str, String, String)) {
    let recorded = |v: &Option<String>| v.clone().unwrap_or_else(|| "not recorded".into());
    differ("version", recorded(&x.version), recorded(&y.version));
    let linked = |b: Option<Built>| match b {
        Some(Built::At(t)) => format!("{} UTC", turbonop_core::text::date_time(u64::from(t))),
        Some(Built::Reproducible(_)) => "reproducibly".into(),
        None => "not recorded".into(),
    };
    differ("linked", linked(x.built), linked(y.built));
    differ("size", x.file_size.to_string(), y.file_size.to_string());
    let hash = |f: &Facts| match f.sha256 {
        Some(h) => {
            use std::fmt::Write as _;
            h.iter().fold("SHA-256 ".to_string(), |mut s, b| {
                let _ = write!(s, "{b:02x}");
                s
            })
        }
        None => "not recorded".into(),
    };
    if x.sha256.is_some() && y.sha256.is_some() {
        differ("contents", hash(x), hash(y));
    }
}

/// What a graph says of a protection, or of something its process needs.
struct Said<'g> {
    key: &'g str,
    name: &'g str,
    what: String,
    why: &'g str,
}

fn protections(g: &Graph) -> Vec<Said<'_>> {
    let list = g.process.protections.iter();
    list.map(|p| Said {
        key: &p.key,
        name: &p.name,
        what: p.verdict.describe().to_string(),
        why: &p.why,
    })
    .collect()
}

fn requirements(g: &Graph) -> Vec<Said<'_>> {
    let list = g.process.requirements.iter();
    list.map(|r| Said {
        key: &r.key,
        name: &r.name,
        what: r.needs.clone(),
        why: &r.why,
    })
    .collect()
}

/// What of `before` and `after`, by each key, isn't the same.
fn changes(before: &[Said<'_>], after: &[Said<'_>]) -> Vec<ProcessChange> {
    let change = |s: &Said<'_>| ProcessChange {
        key: s.key.into(),
        name: s.name.into(),
        old: None,
        new: None,
        old_why: None,
        new_why: None,
    };
    let of = |list: &[Said<'_>], key: &str| {
        let said = list.iter().find(|s| s.key == key);
        (
            said.map(|s| s.what.clone()),
            said.map(|s| s.why.to_string()),
        )
    };
    let gone = before
        .iter()
        .filter(|b| !after.iter().any(|a| a.key == b.key));
    after
        .iter()
        .chain(gone)
        .map(|s| {
            let ((old, old_why), (new, new_why)) = (of(before, s.key), of(after, s.key));
            ProcessChange {
                old,
                new,
                old_why,
                new_why,
                ..change(s)
            }
        })
        .filter(|c| c.old != c.new)
        .collect()
}

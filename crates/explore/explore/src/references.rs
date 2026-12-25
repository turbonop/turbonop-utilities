//! What refers to what in a program: of one function or datum, both ways;
//! why it is there; what no root reaches; the vtables no code refers to; and
//! the functions that are the same as others, in one build or in two.

use std::path::Path;
use std::sync::Arc;

use serde::Serialize;
use turbonop_program::data::address_of;
use turbonop_references::fingerprint::{self, Fingerprints, Mode};
use turbonop_references::xref::{Kept, Linker, Unknown, Xref};

use crate::{Address, Error, Session, managed};

/// What is asked of an image's references.
#[derive(Clone, Copy, Debug)]
pub struct Request<'a> {
    /// The image.
    pub image: &'a Path,
    /// Its debug information (`None`: what is found for it).
    pub debug: Option<&'a Path>,
    /// What of them.
    pub question: Question<'a>,
}

/// What of a program's references is asked. (A name: as the debug
/// information gives it, or shorter if just one answers to it.)
#[derive(Clone, Copy, Debug)]
pub enum Question<'a> {
    /// How much there is, and what no root reaches, the largest first.
    Summary {
        /// How much of that to list.
        limit: usize,
    },
    /// What refers to a function or datum, and what it refers to.
    Of(&'a str),
    /// Why a function or datum is there.
    Why(&'a str),
    /// The vtables no code refers to, the largest first.
    Vtables {
        /// How many to list.
        limit: usize,
    },
    /// The groups of identical functions the linker didn't fold, the
    /// largest saving first.
    Identical {
        /// How many to list.
        limit: usize,
    },
}

/// The answer to a [`Request`].
#[derive(Clone, Debug, Serialize)]
pub struct Response {
    /// What is to be said of the answer: that there was no debug
    /// information.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub notes: Vec<String>,
    /// The answer itself.
    #[serde(flatten)]
    pub found: Found,
}

/// The answer to each [`Question`].
#[derive(Clone, Debug, Serialize)]
#[serde(untagged)]
pub enum Found {
    /// To [`Question::Summary`].
    Summary(Summary),
    /// To [`Question::Of`].
    Of(References),
    /// To [`Question::Why`].
    Why(Why),
    /// To [`Question::Vtables`].
    Vtables(Vtables),
    /// To [`Question::Identical`].
    Identical(Identical),
}

/// A function or datum.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Node {
    /// Its name.
    pub name: String,
    /// Its address, relative to the image's start.
    pub rva: Address,
    /// Its bytes in memory.
    pub size: u64,
    /// Whether it is code.
    pub is_code: bool,
    /// The object it is from, if known.
    pub object: Option<String>,
    /// Whether it was in a COMDAT, if known.
    pub comdat: Option<bool>,
    /// Whether it is another file's, which this one, an object, doesn't
    /// define. (Left out if it isn't.)
    #[serde(skip_serializing_if = "crate::is_false")]
    pub undefined: bool,
}

/// A reference, to or from another function or datum.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Reference {
    /// What kind, as a verb (`calls`).
    #[serde(serialize_with = "crate::word")]
    pub edge: &'static str,
    /// The other's name.
    pub name: String,
    /// Whether the other is another file's, which this one, an object,
    /// doesn't define. (Left out if it isn't.)
    #[serde(skip_serializing_if = "crate::is_false")]
    pub undefined: bool,
}

/// What refers to a function or datum, and what it refers to.
#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct References {
    /// It.
    #[serde(flatten)]
    pub node: Node,
    /// Whether a root reaches it (`None`: not known).
    pub reached: Option<bool>,
    /// What refers to it.
    pub referrers: Vec<Reference>,
    /// What it refers to.
    pub references: Vec<Reference>,
}

/// Why a function or datum is there.
#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Why {
    /// It.
    #[serde(flatten)]
    pub node: Node,
    /// Whether a root reaches it (`None`: not known).
    pub reached: Option<bool>,
    /// That root.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub kept_by: Option<Root>,
    /// The references from the root to it, in order: each to the next.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub chain: Option<Vec<Reference>>,
    /// Why what reaches it can't be known, if it can't.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub unknown: Option<String>,
    /// If no root reaches it, why the linker kept it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub kept: Option<String>,
    /// If no root is known to reach it, what refers to it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub referrers: Option<Vec<Reference>>,
}

/// What a program starts from: its entry point, say.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Root {
    /// Its name.
    pub name: String,
    /// Why it is one.
    pub reason: String,
}

/// How much there is, and what no root reaches.
#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Summary {
    /// How many functions and data.
    pub node_count: usize,
    /// How many of other files' an object refers to besides, and doesn't
    /// define. (Left out if none.)
    #[serde(skip_serializing_if = "is_zero")]
    pub undefined_count: usize,
    /// How many references.
    pub reference_count: usize,
    /// How many roots.
    pub root_count: usize,
    /// The bytes of all the functions and data that are symbols'.
    pub size: u64,
    /// Whose terms the reasons are in: `msvc`, `elf`, `macho`,
    /// `managed`, `bytecode`, `llvm-bitcode`.
    #[serde(serialize_with = "linker_name")]
    pub linker: Linker,
    /// Why what is unreachable can't be known, if it can't: nothing is then
    /// said of it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub unreachable_unknown: Option<String>,
    /// How many no root reaches.
    pub unreachable_count: Option<usize>,
    /// Their bytes.
    pub unreachable_size: Option<u64>,
    /// Those bytes, by why the linker kept them.
    pub kept_sizes: Option<KeptSizes>,
    /// The largest of them.
    pub unreachable: Option<Vec<Unreachable>>,
}

#[allow(clippy::trivially_copy_pass_by_ref)] // (as serde calls it)
fn is_zero(n: &usize) -> bool {
    *n == 0
}

fn linker_name<S: serde::Serializer>(linker: &Linker, serializer: S) -> Result<S::Ok, S::Error> {
    serializer.serialize_str(match linker {
        Linker::Elf => "elf",
        Linker::MachO => "macho",
        Linker::Managed => "managed",
        Linker::Bytecode => "bytecode",
        Linker::Bitcode => "llvm-bitcode",
        _ => "msvc",
    })
}

/// A function or datum no root reaches.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Unreachable {
    /// It.
    #[serde(flatten)]
    pub node: Node,
    /// Why the linker kept it, in short (`None`: not known, without debug
    /// information).
    pub kept: Option<String>,
}

/// The bytes of what no root reaches, by why the linker kept them.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct KeptSizes {
    /// Code in sections with other code.
    pub code_not_comdat: u64,
    /// Data in sections with other data.
    pub data_not_comdat: u64,
    /// What those refer to.
    pub referenced_by_those: u64,
    /// What is in sections of its own.
    pub in_comdats: u64,
    /// What nothing says the section of.
    pub not_known: u64,
}

/// The vtables no code refers to: no constructor or destructor stores
/// them, so no object of the class is made here (or is made in a way the
/// graph doesn't see).
#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Vtables {
    /// How many vtables there are in all.
    pub vtable_count: usize,
    /// How many no code refers to.
    pub without_code_count: usize,
    /// Their bytes.
    pub without_code_size: u64,
    /// The largest of those.
    pub without_code: Vec<LoneVtable>,
}

/// A vtable no code refers to.
#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct LoneVtable {
    /// It.
    #[serde(flatten)]
    pub node: Node,
    /// Whether a root reaches it (`None`: not known).
    pub reached: Option<bool>,
    /// What does refer to it.
    pub referrers: Vec<Reference>,
}

/// Identical functions the linker didn't fold.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Identical {
    /// How many groups of them there are.
    pub group_count: usize,
    /// What folding them all would save.
    pub saving: u64,
    /// The groups that would save the most.
    pub groups: Vec<IdenticalGroup>,
}

/// Functions with the same code, that refers to the same things.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct IdenticalGroup {
    /// What folding them would save.
    pub saving: u64,
    /// Each one's size.
    pub size: u64,
    /// Their names.
    pub functions: Vec<String>,
}

/// Two builds, whose functions are to be compared.
#[derive(Clone, Copy, Debug)]
pub struct ComparisonRequest<'a> {
    /// The new build's image.
    pub image: &'a Path,
    /// Its debug information (`None`: what is found for it).
    pub debug: Option<&'a Path>,
    /// The old build.
    pub base: crate::types::Base<'a>,
    /// How many of each kind to list.
    pub limit: usize,
}

/// Two builds' functions compared: by name the same or changed, then by
/// fingerprint renamed, and the rest added or removed. (Of each kind, how
/// many there are, and the first of them: those changed by how much their
/// size did, the others the largest first.)
#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Comparison {
    /// What is to be said of the answer: which had no debug information.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub notes: Vec<String>,
    /// How many are the same.
    pub unchanged_count: usize,
    /// The same name, other code.
    pub changed: Vec<FunctionPair>,
    /// How many.
    pub changed_count: usize,
    /// The same code, another name.
    pub renamed: Vec<FunctionPair>,
    /// How many.
    pub renamed_count: usize,
    /// Only in the new build.
    pub added: Vec<SizedFunction>,
    /// How many.
    pub added_count: usize,
    /// Only in the old one.
    pub removed: Vec<SizedFunction>,
    /// How many.
    pub removed_count: usize,
}

/// A function in both builds.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct FunctionPair {
    /// Its name in the old one.
    pub old: String,
    /// Its name in the new one.
    pub new: String,
    /// Its size in the old one.
    pub old_size: u64,
    /// Its size in the new one.
    pub new_size: u64,
}

/// A function in one build.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SizedFunction {
    /// Its name.
    pub name: String,
    /// Its size.
    pub size: u64,
}

/// Answers `request`.
///
/// # Errors
///
/// If the image or its debug information can't be read, no one function or
/// datum has the name asked for, or `session` was cancelled.
pub fn compute(session: &Session, request: &Request<'_>) -> Result<Response, Error> {
    let mode = matches!(request.question, Question::Identical { .. }).then_some(Mode::Foldable);
    let asked = match request.question {
        Question::Of(name) | Question::Why(name) => address_of(name),
        _ => None,
    };
    let graph = Graph::read(session, request.image, request.debug, mode, asked)?;
    let x = &*graph.references;
    // (A name that isn't there may be one the image doesn't say.)
    let node = |name| match (asked, graph.asked) {
        (None, _) => node_named(x, name, graph.base),
        (Some(_), Some(node)) => Ok(node),
        (Some(at), None) => Err(Error::NotFound(format!("no function or data at {at:#x}"))),
    };
    let named = |name| match (node(name), graph.notes.first()) {
        (Err(Error::NotFound(why)), Some(note)) => Err(Error::NotFound(format!("{why} ({note})"))),
        (found, _) => found,
    };
    let found = match request.question {
        Question::Summary { limit } => Found::Summary(summary(x, limit)),
        Question::Of(name) => Found::Of(references(x, named(name)?)),
        Question::Why(name) => Found::Why(why(x, named(name)?)),
        Question::Vtables { limit } => Found::Vtables(vtables(x, limit)),
        Question::Identical { limit } => {
            Found::Identical(identical(x, &graph.fingerprints.classes, limit))
        }
    };
    let mut notes = graph.notes;
    let why = match request.question {
        Question::Vtables { .. } => managed::VTABLES.of_linker(x.linker),
        Question::Identical { .. } => managed::IDENTICAL.of_linker(x.linker),
        _ => None,
    };
    notes.extend(why.map(|why| format!("{}: {why}", request.image.display())));
    Ok(Response { notes, found })
}

/// Compares two builds' functions.
///
/// # Errors
///
/// If an image or its debug information can't be read, or `session` was
/// cancelled.
pub fn compare(session: &Session, request: &ComparisonRequest<'_>) -> Result<Comparison, Error> {
    let mode = Some(Mode::Same);
    let new = Graph::read(session, request.image, request.debug, mode, None)?;
    let old = Graph::read(session, request.base.image, request.base.debug, mode, None)?;
    session.check()?;
    let d = fingerprint::compare(
        &old.references,
        &old.fingerprints,
        &new.references,
        &new.fingerprints,
    );
    let (a, b, limit) = (&*old.references, &*new.references, request.limit);
    let pairs = |list: &[(u32, u32)]| {
        list.iter()
            .take(limit)
            .map(|&(o, n)| FunctionPair {
                old: a.names[o as usize].clone(),
                new: b.names[n as usize].clone(),
                old_size: a.size(o),
                new_size: b.size(n),
            })
            .collect()
    };
    let lone = |x: &Xref, list: &[u32]| {
        list.iter()
            .take(limit)
            .map(|&n| SizedFunction {
                name: x.names[n as usize].clone(),
                size: x.size(n),
            })
            .collect()
    };
    Ok(Comparison {
        unchanged_count: d.unchanged,
        changed: pairs(&d.changed),
        changed_count: d.changed.len(),
        renamed: pairs(&d.renamed),
        renamed_count: d.renamed.len(),
        added: lone(b, &d.added),
        added_count: d.added.len(),
        removed: lone(a, &d.removed),
        removed_count: d.removed.len(),
        notes: new.notes.into_iter().chain(old.notes).collect(),
    })
}

/// An image's references, and its nodes' fingerprints, if they are asked
/// for.
struct Graph {
    references: Arc<Xref>,
    fingerprints: Arc<Fingerprints>,
    notes: Vec<String>,
    /// What the image's addresses are shown with added.
    base: u64,
    /// The node at the address asked about.
    asked: Option<u32>,
}

impl Graph {
    fn read(
        session: &Session,
        path: &Path,
        debug: Option<&Path>,
        mode: Option<Mode>,
        asked: Option<u64>,
    ) -> Result<Self, Error> {
        let opened = session.open_or_infer(path, debug)?;
        let program = opened.program()?;
        let references = Arc::clone(program.references()?);
        session.check()?;
        let fingerprints = match mode {
            Some(mode) => program.fingerprints(mode)?,
            None => Arc::new(Fingerprints {
                items: Vec::new(),
                classes: Vec::new(),
                identities: Vec::new(),
            }),
        };
        let place = asked.map(|address| program.place(address)).transpose()?;
        let asked = place.flatten().and_then(|at| references.graph.node_at(at));
        Ok(Self {
            base: turbonop_image::ImageView::image_base(&program.image),
            asked,
            references,
            fingerprints,
            notes: crate::session::notes(&opened),
        })
    }
}

/// The node `name` names (see `turbonop_program_model::lookup`). Of several
/// named so (functions of several files, `static`), none is it: each is told
/// with its address, as shown with `base` added.
fn node_named(x: &Xref, name: &str, base: u64) -> Result<u32, Error> {
    let found = x.find(name);
    let is_it = |&&n: &&u32| x.names[n as usize] == name;
    match (found.first(), found.iter().filter(is_it).count()) {
        (Some(&n), 0) => return Ok(n),
        (Some(_), 1) => {
            let it = found.iter().find(is_it);
            return Ok(*it.unwrap_or(&found[0]));
        }
        _ => {}
    }
    let mut alone = turbonop_program_model::lookup::Lookup::new(name);
    let ids: Vec<u32> = x.ids().collect();
    let nodes = x.graph.nodes();
    alone.offer_all(
        &ids,
        |&i| (nodes[i as usize].start, x.names[i as usize].as_str()),
        |i| ids[i],
    );
    alone
        .take()
        .map_err(|e| Error::NotFound(e.told_apart(base).to_string()))
}

fn node(x: &Xref, n: u32) -> Node {
    let of = x.graph.nodes()[n as usize];
    Node {
        name: x.names[n as usize].clone(),
        rva: Address(of.start),
        size: x.size(n),
        is_code: of.code,
        object: x.object(n).map(ToString::to_string),
        comdat: x.contribution[n as usize].map(|c| c.1),
        undefined: x.is_undefined(n),
    }
}

/// Whether a root reaches `n`: `None` where not being reached says nothing.
fn reached(x: &Xref, n: u32) -> Option<bool> {
    let reached = x.reach.is_reached(n);
    (reached || x.unknown.is_none()).then_some(reached)
}

/// `edges`, each with the name of its other end.
/// `edges` of `x`, by name.
pub(crate) fn named(x: &Xref, edges: &[(u32, turbonop_xref::Edge)]) -> Vec<Reference> {
    edges
        .iter()
        .map(|&(n, e)| Reference {
            edge: e.verb(),
            name: x.names[n as usize].clone(),
            undefined: x.is_undefined(n),
        })
        .collect()
}

fn references(x: &Xref, n: u32) -> References {
    References {
        node: node(x, n),
        reached: reached(x, n),
        referrers: named(x, x.graph.referrers(n)),
        references: named(x, x.graph.references(n)),
    }
}

fn why(x: &Xref, n: u32) -> Why {
    let mut out = Why {
        node: node(x, n),
        reached: reached(x, n),
        kept_by: None,
        chain: None,
        unknown: None,
        kept: None,
        referrers: None,
    };
    if let Some((root, steps)) = x.reach.chain(n) {
        out.reached = Some(true);
        out.kept_by = Some(Root {
            name: x.names[root as usize].clone(),
            reason: x
                .root_reason(root)
                .map(ToString::to_string)
                .unwrap_or_default(),
        });
        let steps: Vec<_> = steps.into_iter().map(|(e, to)| (to, e)).collect();
        out.chain = Some(named(x, &steps));
        return out;
    }
    out.unknown = x.unknown.map(|u| u.to_string());
    if x.unknown.is_none() && x.kinds[n as usize].is_some() {
        out.kept = Some(kept_long(x, n));
    }
    out.referrers = Some(named(x, x.graph.referrers(n)));
    out
}

fn summary(x: &Xref, limit: usize) -> Summary {
    let unreached = unreached(x);
    let known = x.unknown.is_none();
    let sizes = |nodes: &[u32]| nodes.iter().map(|&n| x.size(n)).sum::<u64>();
    Summary {
        node_count: x.names.len() - x.undefined.len(),
        undefined_count: x.undefined.len(),
        reference_count: x.graph.edge_count(),
        root_count: x.roots.len(),
        size: x
            .ids()
            .filter(|&n| x.kinds[n as usize].is_some())
            .map(|n| x.size(n))
            .sum(),
        linker: x.linker,
        unreachable_unknown: x.unknown.as_ref().map(Unknown::to_string),
        // (Were it unknown, these would be of nothing known, not of nothing
        // unreachable.)
        unreachable_count: known.then_some(unreached.len()),
        unreachable_size: known.then(|| sizes(&unreached)),
        kept_sizes: known.then(|| kept_sizes(x, &unreached)),
        unreachable: known.then(|| {
            unreached
                .iter()
                .take(limit)
                .map(|&n| Unreachable {
                    node: node(x, n),
                    kept: (!x.inferred).then(|| kept_short(x, n)),
                })
                .collect()
        }),
    }
}

fn kept_sizes(x: &Xref, unreached: &[u32]) -> KeptSizes {
    let mut t = KeptSizes::default();
    for &n in unreached {
        let size = x.size(n);
        match x.kept(n) {
            Kept::WithSection { code: true } => t.code_not_comdat += size,
            Kept::WithSection { code: false } => t.data_not_comdat += size,
            Kept::ReferencedBy(_) => t.referenced_by_those += size,
            Kept::Comdat => t.in_comdats += size,
            Kept::Unknown => t.not_known += size,
        }
    }
    t
}

fn vtables(x: &Xref, limit: usize) -> Vtables {
    let is_vtable = |n: u32| {
        x.names[n as usize].contains("`vftable'")
            || x.aliases[n as usize]
                .iter()
                .any(|a| a.contains("`vftable'"))
    };
    let code = |n: u32| x.graph.nodes()[n as usize].code;
    let all: Vec<u32> = x
        .ids()
        .filter(|&n| is_vtable(n) && !x.is_undefined(n))
        .collect();
    let mut lone: Vec<u32> = all
        .iter()
        .copied()
        .filter(|&n| !x.graph.referrers(n).iter().any(|&(f, _)| code(f)))
        .collect();
    lone.sort_by_key(|&n| (std::cmp::Reverse(x.size(n)), n));
    Vtables {
        vtable_count: all.len(),
        without_code_count: lone.len(),
        without_code_size: lone.iter().map(|&n| x.size(n)).sum(),
        without_code: lone
            .iter()
            .take(limit)
            .map(|&n| LoneVtable {
                node: node(x, n),
                reached: reached(x, n),
                referrers: named(x, x.graph.referrers(n)),
            })
            .collect(),
    }
}

fn identical(x: &Xref, classes: &[u64], limit: usize) -> Identical {
    let groups = fingerprint::identical(x, classes);
    Identical {
        group_count: groups.len(),
        saving: groups.iter().map(|g| g.1).sum(),
        groups: groups
            .iter()
            .take(limit)
            .map(|(group, saving)| IdenticalGroup {
                saving: *saving,
                size: group.first().map_or(0, |&n| x.size(n)),
                functions: group.iter().map(|&n| x.names[n as usize].clone()).collect(),
            })
            .collect(),
    }
}

/// The file name of `node`'s object, if known.
fn object_name(x: &Xref, n: u32) -> Option<&str> {
    let path = x.object(n)?;
    Some(path.rsplit(['\\', '/']).next().unwrap_or(path))
}

/// Why the linker kept `n`, briefly: what its section was, and its object.
fn kept_short(x: &Xref, n: u32) -> String {
    let elf = x.linker == Linker::Elf;
    let macho = x.linker == Linker::MachO;
    let what = match x.kept(n) {
        Kept::Comdat if macho => "maybe its own atom".to_string(),
        Kept::WithSection { .. } if elf => "not alone in its section".to_string(),
        Kept::WithSection { .. } => "not a COMDAT".to_string(),
        Kept::ReferencedBy(by) => format!("from {}", x.names[by as usize]),
        Kept::Comdat if elf => "maybe its own section".to_string(),
        Kept::Comdat => "COMDAT".to_string(),
        Kept::Unknown => "no contribution".to_string(),
    };
    match object_name(x, n) {
        Some(obj) => format!("{what}, {obj}"),
        None => what,
    }
}

/// Why the linker kept `n`, in a sentence.
fn kept_long(x: &Xref, n: u32) -> String {
    let obj = object_name(x, n).map_or_else(String::new, |o| format!(" of {o}"));
    if x.linker == Linker::MachO {
        return match x.kept(n) {
            Kept::ReferencedBy(by) => format!(
                "the linker kept it because {} refers to it (directly or not), which the linker kept",
                x.names[by as usize]
            ),
            Kept::Unknown => "no compile unit covers it".to_string(),
            _ => format!(
                "it is in atoms{obj} that -dead_strip drops when unreferenced: the link didn't use -dead_strip or kept it (an export, -u, .no_dead_strip), or refers to it in a way not seen here"
            ),
        };
    }
    if x.linker == Linker::Elf {
        return match x.kept(n) {
            Kept::WithSection { code } => format!(
                "the linker kept it with its section{obj}, which has something used in it (compile with {} to let --gc-sections drop it alone)",
                if code {
                    "-ffunction-sections"
                } else {
                    "-fdata-sections"
                }
            ),
            Kept::ReferencedBy(by) => format!(
                "the linker kept it because {} refers to it (directly or not), which the linker kept with its section",
                x.names[by as usize]
            ),
            Kept::Comdat => format!(
                "it may be in a section of its own{obj}, which --gc-sections drops when unreferenced: the link didn't use --gc-sections or kept it (KEEP, --undefined, an export), or refers to it in a way not seen here"
            ),
            Kept::Unknown => "no compile unit covers it".to_string(),
        };
    }
    match x.kept(n) {
        Kept::WithSection { code: true } => format!(
            "the linker kept it with its section{obj}, which is not a COMDAT and has something used in it (compile with /Gy to let /OPT:REF drop it alone)"
        ),
        Kept::WithSection { code: false } => format!(
            "the linker kept it with its section{obj}, which is not a COMDAT and has something used in it (compile with /Gw to let /OPT:REF drop it alone)"
        ),
        Kept::ReferencedBy(by) => format!(
            "the linker kept it because {} refers to it (directly or not), which the linker kept with its section",
            x.names[by as usize]
        ),
        Kept::Comdat => format!(
            "it is a COMDAT{obj}, which /OPT:REF drops when unreferenced: the link used /OPT:NOREF or /INCLUDE, or refers to it in a way not seen here"
        ),
        Kept::Unknown if x.inferred => {
            "without debug information, why the linker kept it isn't known".to_string()
        }
        Kept::Unknown => "no section contribution covers it".to_string(),
    }
}

/// The unreached nodes, largest first (then by address).
fn unreached(x: &Xref) -> Vec<u32> {
    let mut v = x.unreached();
    v.sort_by_key(|&n| (std::cmp::Reverse(x.size(n)), n));
    v
}

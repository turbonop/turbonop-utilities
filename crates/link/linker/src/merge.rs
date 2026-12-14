//! `/MERGE`, as link.exe carries it out: the merges in the order given,
//! over the sections that exist (every input's, discarded or not, and
//! those link.exe makes whatever the inputs), with its diagnostics.
//!
//! link.exe 14.52, as measured (the matrix of section kinds in the private
//! data, `turbolink\merge`):
//!
//! - A merge whose source doesn't exist does nothing, and says nothing.
//! - A merge into a section that doesn't exist makes it, with the
//!   source's attributes, after every input's section (in the merges'
//!   order).
//! - A merge between sections of different attributes warns LNK4254
//!   (the attributes as an image's header has them), but not for
//!   read-only data merged into code (`.rdata` into `.text`).
//! - The destination keeps its memory attributes; its contents become
//!   the stronger of the two: code over initialized data over
//!   uninitialized data.
//! - A section merged already stays where it went: LNK4253, after the
//!   LNK4254 the merge would have warned.
//! - A merge that closes a cycle is fatal: LNK1145 about its source.
//! - `.idata`, `.didat`, `.rsrc` and `.reloc` can't be merged, from or to
//!   (LNK1272); a name with a `$` can't be named (LNK1184).
//! - Of link.exe's own merges, only `.xdata`'s into `.rdata` is one of
//!   these (after the command line's); the rest (imports, exports,
//!   `/GUARD`'s tables, the TLS template, the load configuration's) go
//!   to `.rdata` as no `/MERGE` does, unless the command line merges them
//!   elsewhere. Uninitialized data (`.bss`) goes where `.data` goes,
//!   unless `.data` has become code.
//! - Of its own, `.xdata` and `.edata` go to `.rdata` only while the two
//!   have the same attributes, `/SECTION`'s among them (and a driver's
//!   `.edata` doesn't), `.bss` to `.data` only with the same access; the
//!   imports only if where `.rdata` went is neither written nor executed:
//!   they and `.00cfg` are else a `.idata` of their own. (`.00cfg` goes
//!   where the imports do: with no import loaded, it goes to `.rdata` all
//!   the same, or with `/GUARD`'s tables stays itself.)
//! - `.rdata` merged into another by way of `.edata` is LNK1145, about
//!   `.rdata`.
//! - A driver's import tables but the address table go to `INIT`.

use crate::config::{Config, Merge};
use crate::diagnostic::{Code, Diagnostic};
use crate::object::scn;
use crate::resolve::{FileKind, Resolved};
use turbonop_coff_object::import_object::ImportType;
use turbonop_hash::Map;

/// The contents' kinds, weakest first.
pub(crate) const CONTENTS: u32 =
    scn::CNT_CODE | scn::CNT_INITIALIZED_DATA | scn::CNT_UNINITIALIZED_DATA;

/// The stronger contents of `a` and `b`'s: code over initialized data over
/// uninitialized data (none if neither has any).
pub(crate) fn stronger_contents(a: u32, b: u32) -> u32 {
    let both = (a | b) & CONTENTS;
    if both & scn::CNT_CODE != 0 {
        scn::CNT_CODE
    } else if both & scn::CNT_INITIALIZED_DATA != 0 {
        scn::CNT_INITIALIZED_DATA
    } else {
        both
    }
}

/// What the incremental layout keeps apart, as link.exe does in an
/// incremental image: the imports, delay-load imports, load configuration's
/// guard pointers, and the TLS template.
const APART_INCREMENTAL: &[&str] = &[".idata", ".didat", ".00cfg", ".tls"];

/// Sections link.exe makes whatever the inputs, and their attributes.
const MADE: &[(&[u8], u32)] = &[
    (b".rdata", scn::READ_ONLY_DATA),
    (b".data", scn::DATA),
    (
        b".bss",
        scn::CNT_UNINITIALIZED_DATA | scn::MEM_READ | scn::MEM_WRITE,
    ),
    (b".pdata", scn::READ_ONLY_DATA),
    (b".edata", scn::READ_ONLY_DATA),
    (b".xdata", scn::READ_ONLY_DATA),
    (b".gfids", scn::READ_ONLY_DATA),
    (b".giats", scn::READ_ONLY_DATA),
    (b".gljmp", scn::READ_ONLY_DATA),
    (b".gehcont", scn::READ_ONLY_DATA),
    (b".debug", scn::READ_ONLY_DATA | scn::MEM_DISCARDABLE),
];

/// The attributes of the section of link.exe's own named `name`, if it
/// makes one whatever the inputs.
pub(crate) fn made_by_link(name: &[u8]) -> Option<u32> {
    MADE.iter().find(|(n, _)| *n == name).map(|&(_, c)| c)
}

/// link.exe's merges that aren't `/MERGE`s: where these go unless the
/// command line says otherwise.
const PLACED: &[(&str, &str)] = &[
    (".idata", ".rdata"),
    (".didat", ".rdata"),
    (".edata", ".rdata"),
    (".00cfg", ".rdata"),
    (".gfids", ".rdata"),
    (".giats", ".rdata"),
    (".gljmp", ".rdata"),
    (".gehcont", ".rdata"),
    (".tls", ".rdata"),
];

/// The attributes of section `name`, `characteristics` without `/SECTION`,
/// as `/SECTION` gives them (link.exe 14.52): read, write or execute given
/// are the section's access, those alone (`.data,E`: execute only); the
/// others are added.
pub(crate) fn attributes_given(config: &Config, name: &[u8], characteristics: u32) -> u32 {
    let mut now = characteristics;
    for a in config.sections.iter().filter(|a| a.name.as_bytes() == name) {
        let kept = if a.replaces_access {
            now & !scn::ACCESS
        } else {
            now
        };
        now = (kept | a.set) & !a.clear;
        if a.not_paged {
            now |= scn::MEM_NOT_PAGED;
        }
    }
    now
}

/// The attributes of the section `/SECTION:name` speaks of (without it),
/// if link.exe has one, though it may be merged into another: an input's,
/// one link.exe makes, or the imports'. Never the base relocations', made
/// later.
pub(crate) fn section_spoken_of(plan: &Plan, name: &[u8]) -> Option<u32> {
    match name {
        b".reloc" => None,
        b".idata" | b".didat" => Some(scn::DATA),
        _ => plan
            .inputs
            .iter()
            .find(|i| i.0 == name)
            .map(|i| i.1)
            .or_else(|| made_by_link(name)),
    }
}

/// Sections that can't be merged.
const UNMERGEABLE: &[&str] = &[".idata", ".didat", ".rsrc", ".reloc"];

/// What the link's `/MERGE`s come to.
#[derive(Debug, Default)]
pub struct Plan {
    /// The merges the layout follows (source, destination), in order: the
    /// command line's that apply, then link.exe's own.
    pub merges: Vec<(Vec<u8>, Vec<u8>)>,
    /// The sections the merges made (no input has them), in the order
    /// made, with the attributes each was made with.
    pub made: Vec<(Vec<u8>, u32)>,
    /// Which of `merges` is link.exe's own of uninitialized data (`.bss`)
    /// to where `.data` goes, if it makes it: what goes by it is laid out
    /// after the rest of the section.
    pub bss_follows: Option<usize>,
    /// Whether link.exe placed the export directory (`.edata`) itself:
    /// among the last groups, not by its name.
    pub exports_placed: bool,
    /// Where a driver's import tables but the address table go, if apart
    /// from it.
    pub import_directory: Option<Vec<u8>>,
    /// The section names the inputs have ([`existing`]).
    pub inputs: Vec<(&'static [u8], u32)>,
    /// The sources of `merges` that change no attributes where they go:
    /// link.exe's own placing of the section `.tls` went to (see [`plan`]).
    pub unchanging: Vec<Vec<u8>>,
    /// LNK4254, LNK4253, LNK1145, LNK1272, LNK1184.
    pub diagnostics: Vec<Diagnostic>,
    /// Whether one of them stops the link.
    pub fatal: bool,
}

/// An input section's attributes as the image's section has them
/// (those [`scn::OUTPUT_MASK`] keeps): on x86, a `.CRT` section's as
/// read-only data's, writable or not, as link.exe 14.52 takes them (one
/// `.CRT`, read-only, with no LNK4078 for a writable `.CRT$XLB` among
/// the CRT's read-only ones; x64 keeps them apart).
/// One that says nothing of its contents has initialized data.
pub(crate) fn output_characteristics(name: &[u8], characteristics: u32, x86: bool) -> u32 {
    let c = crate::object::with_contents(characteristics & scn::OUTPUT_MASK);
    if x86 && (name == b".CRT" || name.starts_with(b".CRT$")) {
        c & !scn::MEM_WRITE
    } else {
        c
    }
}

/// The section names the inputs have (`$` suffixes aside), each with its
/// first section's attributes, in the order the link meets them (the code
/// generated for `/GL` objects, where it joined the link). An imported
/// function has `.text`, its thunk's, used or not.
pub(crate) fn existing(r: &Resolved) -> Vec<(&'static [u8], u32)> {
    let x86 = r.config.target_machine().is_x86();
    let mut seen: turbonop_hash::Set<&[u8]> = turbonop_hash::Set::default();
    let mut all: Vec<(&[u8], u32)> = Vec::new();
    let first = r
        .files
        .first()
        .is_some_and(|f| f.name == crate::resolve::LTCG_FILE);
    let (generated, files) = r.files.split_at(usize::from(first));
    let join = (r.ltcg_join as usize)
        .saturating_sub(generated.len())
        .min(files.len());
    let met = files[..join].iter().chain(generated).chain(&files[join..]);
    for file in met {
        let object = match &file.kind {
            FileKind::Object { object, .. } => object,
            FileKind::Import { import, .. } => {
                if import.kind == ImportType::Code && seen.insert(b".text") {
                    all.push((b".text", scn::CNT_CODE | scn::MEM_EXECUTE | scn::MEM_READ));
                }
                continue;
            }
        };
        for &(name, characteristics) in &object.section_names {
            if seen.insert(name) {
                all.push((name, output_characteristics(name, characteristics, x86)));
            }
        }
    }
    all
}

/// The merges' names checked as link.exe checks them first (LNK1184,
/// LNK1272): the diagnostic that stops the link, if one does.
fn checked_names(config: &Config) -> Option<Diagnostic> {
    for merge in &config.merges {
        let (a, b) = (&merge.from, &merge.into);
        if a.contains('$') || b.contains('$') {
            let bad = if a.contains('$') { a } else { b };
            return Some(Diagnostic::error(
                Code::BAD_SECTION_NAME,
                format!("'{bad}' can't name a section, in 'MERGE:{a}={b}'"),
            ));
        }
        for n in [a, b] {
            if UNMERGEABLE.contains(&n.as_str()) {
                return Some(Diagnostic::error(
                    Code::CANNOT_MERGE,
                    format!("section '{n}' can't be merged"),
                ));
            }
        }
    }
    None
}

/// One section as the merges see it.
struct Section {
    /// Its attributes now (an image header's).
    characteristics: u32,
    /// Where it was merged, if it was.
    into: Option<usize>,
}

/// Where section `at`'s merges take it: the section it ends in.
fn terminal(sections: &[Section], mut at: usize) -> usize {
    for _ in 0..=sections.len() {
        match sections[at].into {
            Some(next) => at = next,
            None => break,
        }
    }
    at
}

/// Whether section `from` was merged into `to`, perhaps by way of others.
fn leads_to(sections: &[Section], from: usize, to: usize) -> bool {
    let mut at = from;
    for _ in 0..=sections.len() {
        match sections[at].into {
            Some(next) if next == to => return true,
            Some(next) => at = next,
            None => break,
        }
    }
    false
}

/// LNK1145, about section `name`.
fn circle(name: &[u8]) -> Diagnostic {
    Diagnostic::error(
        Code::MERGES_IN_A_CIRCLE,
        format!(
            "the /MERGE options go round in a circle at section '{}'",
            String::from_utf8_lossy(name)
        ),
    )
}

/// The link's `/MERGE`s, carried out as link.exe does.
pub fn plan(r: &Resolved) -> Plan {
    let config = &r.config;
    let mut plan = Plan::default();
    if let Some(e) = checked_names(config) {
        plan.diagnostics.push(e);
        plan.fatal = true;
        return plan;
    }
    plan.inputs = existing(r);
    let mut names: Map<Vec<u8>, usize> = Map::default();
    let mut sections: Vec<Section> = Vec::new();
    for &(n, c) in MADE.iter().chain(&plan.inputs) {
        match names.get(n) {
            // (An input's attributes win over link.exe's own for a
            // section it makes.)
            Some(&i) => sections[i].characteristics = c,
            None => {
                names.insert(n.to_vec(), sections.len());
                sections.push(Section {
                    characteristics: c,
                    into: None,
                });
            }
        }
    }
    // (Section `name`'s attributes now, `/SECTION`'s too.)
    let given_to = |names: &Map<Vec<u8>, usize>, sections: &[Section], name: &[u8]| {
        let own = names.get(name).map_or(0, |&i| sections[i].characteristics);
        attributes_given(config, name, own)
    };
    // (link.exe's own placings it doesn't make in this link.)
    let mut apart: Vec<&str> = Vec::new();
    let own = Merge {
        from: ".xdata".to_owned(),
        into: ".rdata".to_owned(),
        by: None,
    };
    let given = config.merges.iter().map(|m| (m, true));
    for (merge, given) in given.chain([(&own, false)]) {
        let (a, b) = (
            merge.from.as_bytes().to_vec(),
            merge.into.as_bytes().to_vec(),
        );
        // (A directive's: about its object.)
        let warning = |code: Code, message| match &merge.by {
            Some(object) => Diagnostic::warning(code, message).about(object),
            None => Diagnostic::warning(code, message),
        };
        let Some(&from) = names.get(&a) else {
            continue;
        };
        if !given
            && sections[from].into.is_none()
            && given_to(&names, &sections, &a) != given_to(&names, &sections, &b)
        {
            apart.push(".xdata");
            continue;
        }
        let to = match names.get(&b) {
            Some(&to) => {
                let (fc, tc) = (sections[from].characteristics, sections[to].characteristics);
                // (link.exe's own merge says nothing of it.)
                if given && fc != tc && !(fc == scn::READ_ONLY_DATA && tc & scn::CNT_CODE != 0) {
                    plan.diagnostics.push(warning(Code::MERGE_ATTRIBUTES_DIFFER,
                        format!(
                            "merging section '{}' ({fc:08X}) into '{}' ({tc:08X}), whose attributes it takes",
                            String::from_utf8_lossy(&a),
                            String::from_utf8_lossy(&b)
                        ),
                    ));
                }
                Some(to)
            }
            None => None,
        };
        if let Some(already) = sections[from].into {
            if Some(already) != to {
                let name = names
                    .iter()
                    .find(|(_, i)| **i == already)
                    .map(|(n, _)| String::from_utf8_lossy(n).into_owned())
                    .unwrap_or_default();
                plan.diagnostics.push(warning(Code::MERGED_ALREADY,
                    format!(
                        "section '{}' isn't merged into '{}': an earlier /MERGE took it to '{name}'",
                        String::from_utf8_lossy(&a),
                        String::from_utf8_lossy(&b)
                    ),
                ));
            }
            continue;
        }
        let to = to.unwrap_or_else(|| {
            sections.push(Section {
                characteristics: sections[from].characteristics,
                into: None,
            });
            names.insert(b.clone(), sections.len() - 1);
            plan.made.push((b.clone(), sections[from].characteristics));
            sections.len() - 1
        });
        let fc = sections[from].characteristics;
        let tc = &mut sections[to].characteristics;
        *tc = (*tc & !CONTENTS) | stronger_contents(*tc, fc);
        sections[from].into = Some(to);
        // (A cycle: the destination's way leads back.)
        let mut at = to;
        for _ in 0..=sections.len() {
            if at == from {
                plan.diagnostics.push(circle(&a));
                plan.fatal = true;
                return plan;
            }
            match sections[at].into {
                Some(next) => at = next,
                None => break,
            }
        }
        if given {
            plan.merges.push((a, b));
        }
    }
    // (The incremental layout keeps apart what link.exe keeps apart in an
    // incremental image: the imports, delay-load imports, load
    // configuration's guard pointers, and the TLS template.)
    if config.incremental_layout() {
        apart.extend(APART_INCREMENTAL);
    }
    if let (Some(&data), Some(&exports)) = (
        names.get(b".rdata".as_slice()),
        names.get(b".edata".as_slice()),
    ) && sections[exports].into.is_some()
        && leads_to(&sections, data, exports)
    {
        plan.diagnostics.push(circle(b".rdata"));
        plan.fatal = true;
        return plan;
    }
    let driver = config.driver.is_some();
    // (Nor with `.rdata` merged into it.)
    let has_read_only_data = match (
        names.get(b".rdata".as_slice()),
        names.get(b".edata".as_slice()),
    ) {
        (Some(&data), Some(&exports)) => terminal(&sections, data) == exports,
        _ => false,
    };
    if driver
        || has_read_only_data
        || given_to(&names, &sections, b".edata") != given_to(&names, &sections, b".rdata")
    {
        apart.push(".edata");
    }
    // (The section `.rdata` was merged into, as it is without `/SECTION`;
    // not where that one went in turn.)
    let changeable = names.get(b".rdata".as_slice()).is_some_and(|&i| {
        let direct = sections[i].into.unwrap_or(i);
        sections[direct].characteristics & (scn::MEM_WRITE | scn::MEM_EXECUTE) != 0
    });
    let imports_apart = changeable && !config.incremental_layout();
    if imports_apart {
        apart.push(".idata");
        if r.loads_imports(false) {
            apart.push(".00cfg");
        }
    } else if driver {
        plan.import_directory = Some(b"INIT".to_vec());
    }
    // (`.00cfg`, the guard pointers, goes where the imports do: in an image
    // with `/GUARD`'s tables that loads none, it stays itself.)
    let guard_pointers_stay = config.guard_tables() && !r.loads_imports(false);
    if guard_pointers_stay {
        apart.push(".00cfg");
    }
    // link.exe's own placings, after the command line's merges, each
    // silent and changing no attributes: a section the command line merged
    // stays where it went, but the TLS template's placing is of wherever
    // `.tls` went (`/MERGE:.tls=.x` takes `.x` into `.rdata`). One that
    // closes a cycle is LNK1145, for its source (`.rdata=.tls`: `.tls`;
    // `.tls=.rdata`: `.rdata`).
    {
        let name_of = |names: &Map<Vec<u8>, usize>, i: usize| {
            names
                .iter()
                .find(|(_, at)| **at == i)
                .map(|(n, _)| n.clone())
                .unwrap_or_default()
        };
        for &(a, b) in PLACED.iter().filter(|(a, _)| !apart.contains(a)) {
            let (Some(&from), Some(&to)) = (names.get(a.as_bytes()), names.get(b.as_bytes()))
            else {
                continue;
            };
            let from = if a == ".tls" {
                terminal(&sections, from)
            } else if sections[from].into.is_some() {
                continue;
            } else {
                from
            };
            if terminal(&sections, to) == from {
                plan.diagnostics.push(circle(&name_of(&names, from)));
                plan.fatal = true;
                return plan;
            }
            sections[from].into = Some(to);
            if a == ".tls" && Some(&from) != names.get(a.as_bytes()) {
                let source = name_of(&names, from);
                plan.unchanging.push(source.clone());
                plan.merges.push((source, b.as_bytes().to_vec()));
            }
        }
    }
    // A merge of the command line's whose source no input has still
    // names where such a section of the linker's goes.
    let user = config
        .merges
        .iter()
        .map(|m| (m.from.as_bytes().to_vec(), m.into.as_bytes().to_vec()));
    for (a, b) in user {
        if !names.contains_key(&a) && !plan.merges.iter().any(|(f, _)| *f == a) {
            plan.merges.push((a, b));
        }
    }
    // Uninitialized data (.bss) follows .data where it goes, unless
    // either has become code, or .data went into .bss.
    let code = |n: &[u8]| {
        names
            .get(n)
            .is_some_and(|&i| sections[i].characteristics & scn::CNT_CODE != 0)
    };
    let bss_apart = code(b".data")
        || code(b".bss")
        || match (
            names.get(b".data".as_slice()),
            names.get(b".bss".as_slice()),
        ) {
            (Some(&d), Some(&b)) => terminal(&sections, d) == b,
            _ => false,
        }
        || (given_to(&names, &sections, b".data") ^ given_to(&names, &sections, b".bss"))
            & !CONTENTS
            != 0;
    let mut own: Vec<(&str, &str)> = PLACED
        .iter()
        .copied()
        .chain([(".xdata", ".rdata")])
        .filter(|(a, _)| !apart.contains(a))
        .collect();
    if imports_apart && r.loads_imports(false) {
        own.push((".00cfg", ".idata"));
    }
    if !bss_apart {
        own.push((".bss", ".data"));
    }
    for (a, b) in own {
        if !plan.merges.iter().any(|(f, _)| f == a.as_bytes()) {
            if a == ".bss" {
                plan.bss_follows = Some(plan.merges.len());
            }
            plan.exports_placed |= a == ".edata";
            plan.merges
                .push((a.as_bytes().to_vec(), b.as_bytes().to_vec()));
        }
    }
    plan
}

/// The merges a link with `config` makes whatever its inputs are: the
/// command line's, then link.exe's own that it doesn't change. (What its
/// sections' attributes change, only [`plan`] knows.)
pub(crate) fn usual(config: &Config) -> Vec<(Vec<u8>, Vec<u8>)> {
    let mut merges: Vec<(Vec<u8>, Vec<u8>)> = config
        .merges
        .iter()
        .map(|m| (m.from.as_bytes().to_vec(), m.into.as_bytes().to_vec()))
        .collect();
    let own = PLACED
        .iter()
        .chain(&[(".xdata", ".rdata"), (".bss", ".data")]);
    for (a, b) in own {
        let apart = config.incremental_layout() && APART_INCREMENTAL.contains(a);
        if !apart && !merges.iter().any(|(f, _)| f == a.as_bytes()) {
            merges.push((a.as_bytes().to_vec(), b.as_bytes().to_vec()));
        }
    }
    merges
}

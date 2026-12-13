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

use crate::config::{Config, Merge};
use crate::object::scn;
use crate::resolve::{FileKind, LinkError, Resolved};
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

/// Sections link.exe makes whatever the inputs, and their attributes.
const MADE: &[(&[u8], u32)] = &[
    (b".rdata", 0x4000_0040),
    (b".data", 0xC000_0040),
    (b".bss", 0xC000_0080),
    (b".pdata", 0x4000_0040),
    (b".edata", 0x4000_0040),
    (b".xdata", 0x4000_0040),
    (b".gfids", 0x4000_0040),
    (b".giats", 0x4000_0040),
    (b".gljmp", 0x4000_0040),
    (b".gehcont", 0x4000_0040),
    (b".debug", 0x4200_0040),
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
    /// The sources of `merges` that change no attributes where they go:
    /// link.exe's own placing of the section `.tls` went to (see [`plan`]).
    pub unchanging: Vec<Vec<u8>>,
    /// LNK4254, LNK4253, LNK1145, LNK1272, LNK1184.
    pub diagnostics: Vec<LinkError>,
    /// Whether one of them stops the link.
    pub fatal: bool,
}

fn fatal(code: u32, message: String) -> LinkError {
    LinkError {
        code,
        message,
        warning: false,
        source: None,
    }
}

fn warning(code: u32, message: String) -> LinkError {
    LinkError {
        code,
        message,
        warning: true,
        source: None,
    }
}

/// An input section's attributes as the image's section has them
/// (those [`scn::OUTPUT_MASK`] keeps): on x86, a `.CRT` section's as
/// read-only data's, writable or not, as link.exe 14.52 takes them (one
/// `.CRT`, read-only, with no LNK4078 for a writable `.CRT$XLB` among
/// the CRT's read-only ones; x64 keeps them apart).
pub(crate) fn output_characteristics(name: &[u8], characteristics: u32, x86: bool) -> u32 {
    let c = characteristics & scn::OUTPUT_MASK;
    if x86 && (name == b".CRT" || name.starts_with(b".CRT$")) {
        c & !scn::MEM_WRITE
    } else {
        c
    }
}

/// The section names the inputs have (`$` suffixes aside), each with its
/// first section's attributes, in the order the link meets them; on every
/// core.
pub(crate) fn existing(r: &Resolved) -> Vec<(&'static [u8], u32)> {
    let x86 = r.config.target_machine().is_x86();
    // (A list for each stretch of files, not each file: the first of each
    // name in the stretch, as the first in the link is the first in its
    // stretch.)
    let per_chunk = turbonop_par::map_chunks(&r.files, 256, |files| {
        let mut names: Vec<(&'static [u8], u32)> = Vec::new();
        // (Those seen, found by hash: 14 million sections each compared
        // with every name before it took chrome.dll 0.4 s.)
        let mut seen: turbonop_hash::Set<&[u8]> = turbonop_hash::Set::default();
        for file in files {
            let FileKind::Object { object, .. } = &file.kind else {
                continue;
            };
            for s in &object.sections {
                let name = s.name(object);
                let base = name
                    .iter()
                    .position(|&b| b == b'$')
                    .map_or(name, |i| &name[..i]);
                if seen.insert(base) {
                    names.push((base, output_characteristics(name, s.characteristics, x86)));
                }
            }
        }
        vec![names]
    });
    let mut seen: turbonop_hash::Set<&[u8]> = turbonop_hash::Set::default();
    let mut all = Vec::new();
    for names in per_chunk {
        for (n, c) in names {
            if seen.insert(n) {
                all.push((n, c));
            }
        }
    }
    all
}

/// The merges' names checked as link.exe checks them first (LNK1184,
/// LNK1272): the diagnostic that stops the link, if one does.
fn checked_names(config: &Config) -> Option<LinkError> {
    for merge in &config.merges {
        let (a, b) = (&merge.from, &merge.into);
        if a.contains('$') || b.contains('$') {
            let bad = if a.contains('$') { a } else { b };
            return Some(fatal(
                1184,
                format!(
                    "invalid section name '{bad}' specified in option or directive 'MERGE:{a}={b}'"
                ),
            ));
        }
        for n in [a, b] {
            if UNMERGEABLE.contains(&n.as_str()) {
                return Some(fatal(1272, format!("cannot merge '{n}' with any section")));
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

/// The link's `/MERGE`s, carried out as link.exe does.
pub fn plan(r: &Resolved) -> Plan {
    let config = &r.config;
    let mut plan = Plan::default();
    if let Some(e) = checked_names(config) {
        plan.diagnostics.push(e);
        plan.fatal = true;
        return plan;
    }
    // (Without a merge of the command line's, link.exe's own: nothing to
    // carry out.)
    let mut names: Map<Vec<u8>, usize> = Map::default();
    let mut sections: Vec<Section> = Vec::new();
    if !config.merges.is_empty() {
        let inputs = existing(r);
        for &(n, c) in MADE.iter().chain(&inputs) {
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
    }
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
        let warning = |code, message| match &merge.by {
            Some(object) => warning(code, message).about(object),
            None => warning(code, message),
        };
        let Some(&from) = names.get(&a) else {
            continue;
        };
        let to = match names.get(&b) {
            Some(&to) => {
                let (fc, tc) = (sections[from].characteristics, sections[to].characteristics);
                // (link.exe's own merge says nothing of it.)
                if given && fc != tc && !(fc == 0x4000_0040 && tc == 0x6000_0020) {
                    plan.diagnostics.push(warning(
                        4254,
                        format!(
                            "section '{}' ({fc:08X}) merged into '{}' ({tc:08X}) with different attributes",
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
                plan.diagnostics.push(warning(
                    4253,
                    format!(
                        "section '{}' not merged into '{}';  already merged into '{name}'",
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
                plan.diagnostics.push(fatal(
                    1145,
                    format!(
                        "/MERGE created circular link for section '{}'",
                        String::from_utf8_lossy(&a)
                    ),
                ));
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
    let apart: &[&str] = if config.turbonop.incremental {
        &[".idata", ".didat", ".00cfg", ".tls"]
    } else {
        &[]
    };
    // link.exe's own placings, after the command line's merges, each
    // silent and changing no attributes: a section the command line merged
    // stays where it went, but the TLS template's placing is of wherever
    // `.tls` went (`/MERGE:.tls=.x` takes `.x` into `.rdata`). One that
    // closes a cycle is LNK1145, for its source (`.rdata=.tls`: `.tls`;
    // `.tls=.rdata`: `.rdata`).
    if !config.merges.is_empty() {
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
                plan.diagnostics.push(fatal(
                    1145,
                    format!(
                        "/MERGE created circular link for section '{}'",
                        String::from_utf8_lossy(&name_of(&names, from))
                    ),
                ));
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
        };
    let mut own: Vec<(&str, &str)> = PLACED
        .iter()
        .copied()
        .filter(|(a, _)| !apart.contains(a))
        .collect();
    own.push((".xdata", ".rdata"));
    if !bss_apart {
        own.push((".bss", ".data"));
    }
    for (a, b) in own {
        if !plan.merges.iter().any(|(f, _)| f == a.as_bytes()) {
            if a == ".bss" {
                plan.bss_follows = Some(plan.merges.len());
            }
            plan.merges
                .push((a.as_bytes().to_vec(), b.as_bytes().to_vec()));
        }
    }
    plan
}

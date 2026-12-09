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

use crate::config::Config;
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

/// The section names the inputs have (`$` suffixes aside), each with its
/// first section's attributes, in the order the link meets them; on every
/// core.
pub(crate) fn existing(r: &Resolved) -> Vec<(&'static [u8], u32)> {
    let per_file = turbonop_par::map_range(r.files.len(), 16, |f| {
        let mut names: Vec<(&'static [u8], u32)> = Vec::new();
        if let FileKind::Object { object, .. } = &r.files[f].kind {
            for s in &object.sections {
                let name = s.name;
                let base = name
                    .iter()
                    .position(|&b| b == b'$')
                    .map_or(name, |i| &name[..i]);
                if !names.iter().any(|(n, _)| *n == base) {
                    names.push((base, s.characteristics & scn::OUTPUT_MASK));
                }
            }
        }
        names
    });
    let mut seen: turbonop_hash::Set<&[u8]> = turbonop_hash::Set::default();
    let mut all = Vec::new();
    for names in per_file {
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
    for (a, b) in &config.merges {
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

/// The link's `/MERGE`s, carried out as link.exe does.
pub fn plan(r: &Resolved) -> Plan {
    let config = &r.config;
    let mut plan = Plan::default();
    if let Some(e) = checked_names(config) {
        plan.diagnostics.push(e);
        plan.fatal = true;
        return plan;
    }
    let user: Vec<(Vec<u8>, Vec<u8>)> = config
        .merges
        .iter()
        .map(|(a, b)| (a.as_bytes().to_vec(), b.as_bytes().to_vec()))
        .collect();
    // (Without a merge of the command line's, link.exe's own: nothing to
    // carry out.)
    let mut names: Map<Vec<u8>, usize> = Map::default();
    let mut sections: Vec<Section> = Vec::new();
    if !user.is_empty() {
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
    let real = user
        .iter()
        .map(|m| (m.clone(), true))
        .chain([((b".xdata".to_vec(), b".rdata".to_vec()), false)]);
    for ((a, b), given) in real {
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
    // A merge of the command line's whose source no input has still
    // names where such a section of the linker's goes.
    for (a, b) in &user {
        if !names.contains_key(a) && !plan.merges.iter().any(|(f, _)| f == a) {
            plan.merges.push((a.clone(), b.clone()));
        }
    }
    // Uninitialized data (.bss) follows .data where it goes, unless
    // either has become code, or .data went into .bss.
    let terminal = |mut at: usize| {
        for _ in 0..=sections.len() {
            match sections[at].into {
                Some(next) => at = next,
                None => break,
            }
        }
        at
    };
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
            (Some(&d), Some(&b)) => terminal(d) == b,
            _ => false,
        };
    // (The incremental layout keeps apart what link.exe keeps apart in an
    // incremental image: the imports, delay-load imports, load
    // configuration's guard pointers, and the TLS template.)
    let apart: &[&str] = if config.turbonop.incremental {
        &[".idata", ".didat", ".00cfg", ".tls"]
    } else {
        &[]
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

//! What PE images export, and every import checked against it.

use std::collections::{HashMap, HashSet};

use turbonop_coff::Machine;
use turbonop_image::{AnyImage, ExportTarget, ImageView};

use super::{MAX_IMPORTS, file_name, lossy, wanted};
use crate::dotnet;
use crate::search::Arch;
use crate::{Ctx, DepKind, Import, ImportStatus, Loaded};

/// The most forwarders followed in a chain.
const MAX_FORWARDS: usize = 256;

#[derive(Default)]
pub(super) struct Exports {
    names: HashMap<String, Option<String>>,
    ordinals: HashMap<u16, Option<String>>,
}

/// `image`'s exports: by name (and its forwarder), by ordinal.
fn exports_of(image: &AnyImage<'_>) -> Exports {
    let mut e = Exports::default();
    for x in image.exports() {
        let fwd = match x.target {
            ExportTarget::Forwarder(f) => Some(lossy(f)),
            ExportTarget::Address(_) | ExportTarget::Reexport { .. } | ExportTarget::Index(_) => {
                None
            }
        };
        if let Some(n) = &x.name {
            e.names.insert(lossy(n), fwd.clone());
        }
        if let Some(o) = x.ordinal.and_then(|o| u16::try_from(o).ok()) {
            e.ordinals.insert(o, fwd);
        }
    }
    e
}

/// Module `m`'s exports (read once).
fn exports<'c>(ctx: &'c mut Ctx<'_>, m: usize) -> Option<&'c Exports> {
    if !ctx.pe.exports.contains_key(&m) {
        let e = ctx.loaded[m]
            .as_ref()
            .and_then(Loaded::image)
            .map(|i| exports_of(&i))
            .unwrap_or_default();
        ctx.graph.modules[m].exports = e.ordinals.len().max(e.names.len());
        ctx.pe.exports.insert(m, e);
    }
    ctx.pe.exports.get(&m)
}

/// Whether the 32-bit x86 module `m` exports `name` as `__stdcall` functions
/// are: `_name@8`.
pub(crate) fn has_decorated(ctx: &mut Ctx<'_>, m: usize, name: &str) -> bool {
    let x86 = ctx.search.arch.as_ref().and_then(Arch::pe_machine) == Some(Machine::I386);
    let start = format!("_{name}@");
    x86 && exports(ctx, m).is_some_and(|e| {
        let ends = e.names.keys().filter_map(|n| n.strip_prefix(&start));
        ends.into_iter()
            .any(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()))
    })
}

/// Checks every import against its DLL's exports, following forwarders
/// (adding the DLLs they name, and what those load): first what the process
/// starts with, then what only a delay-loaded import comes to.
pub(crate) fn check(ctx: &mut Ctx<'_>) {
    let mut early = HashSet::new();
    let mut late = HashSet::new();
    loop {
        // (Each may have added others.)
        let next: Vec<usize> = crate::process::startup(&ctx.graph)
            .into_iter()
            .filter(|&m| early.insert(m))
            .collect();
        if next.is_empty() {
            break;
        }
        for m in next {
            check_module(ctx, m, |kind| !kind.later(), DepKind::Forwarder);
        }
    }
    loop {
        let next: Vec<usize> = (0..ctx.graph.modules.len())
            .filter(|&m| late.insert(m))
            .collect();
        if next.is_empty() {
            break;
        }
        for m in next {
            let checked = early.contains(&m);
            let these = |kind: DepKind| !checked || kind.later();
            check_module(ctx, m, these, DepKind::DelayForwarder);
        }
    }
}

/// Checks what module `first`, and those after it, import: loaded by name as
/// the program runs, or by what is.
pub(crate) fn check_loaded_later(ctx: &mut Ctx<'_>, first: usize) {
    let mut m = first;
    while m < ctx.graph.modules.len() {
        check_module(ctx, m, |_| true, DepKind::DelayForwarder);
        m += 1;
    }
}

/// How many symbols module `m` exports.
pub(crate) fn exports_count(ctx: &mut Ctx<'_>, m: usize) -> usize {
    exports(ctx, m);
    ctx.graph.modules[m].exports
}

/// Checks what module `m` imports by the kinds `these`; the forwarders that
/// follows are of the kind `forwarder`.
fn check_module(ctx: &mut Ctx<'_>, m: usize, these: impl Fn(DepKind) -> bool, forwarder: DepKind) {
    if ctx.loaded[m].is_some()
        && m != 0
        && !ctx.graph.modules[m].followed
        && (ctx.options.system || !ctx.graph.modules[m].system)
    {
        // (A module a forwarder added: what it loads.)
        expand(ctx, m);
    }
    for d in 0..ctx.graph.modules[m].deps.len() {
        let dep = &mut ctx.graph.modules[m].deps[d];
        let target = dep.module;
        // (A forwarder's were when it was followed.)
        // (And what is looked up as it runs, apart: `run_time`.)
        if matches!(
            dep.kind,
            DepKind::Forwarder | DepKind::DelayForwarder | DepKind::RunTime
        ) || !these(dep.kind)
            || ctx.loaded[target].is_none()
        {
            continue;
        }
        let mut imports = std::mem::take(&mut dep.imports);
        let kind = ctx.graph.modules[m].deps[d].kind;
        let name = ctx.graph.modules[m].deps[d].name.clone();
        for (at, i) in imports.iter_mut().enumerate() {
            i.status = match kind {
                DepKind::Reference => dotnet::look_up_type(ctx, target, i),
                DepKind::PlatformInvoke => {
                    dotnet::look_up_function(ctx, (m, &name, at), target, i)
                },
                _ => lookup(ctx, target, i, forwarder),
            };
        }
        ctx.graph.modules[m].deps[d].imports = imports;
    }
}

/// Reads what module `m` loads (one a forwarder added after the search).
fn expand(ctx: &mut Ctx<'_>, m: usize) {
    ctx.graph.modules[m].followed = true;
    for w in wanted(ctx, m) {
        let (target, _) = ctx.find(m, &w.name, w.kind);
        ctx.graph.modules[m].deps.push(crate::Dep {
            name: w.name,
            kind: w.kind,
            module: target,
            imports: w.imports,
        });
    }
}

/// Whether module `m` exports `import`, following forwarders (adding the
/// DLLs they name to the graph, by `kind`).
pub(crate) fn lookup(ctx: &mut Ctx<'_>, m: usize, import: &Import, kind: DepKind) -> ImportStatus {
    // The forwarders followed: each one's module, its dependency on the
    // next one's, what it asks of that, and its text.
    let mut chain: Vec<(usize, usize, Import, String)> = Vec::new();
    let mut seen = HashSet::new();
    let (mut at, mut wanted) = (m, import.clone());
    let end = loop {
        let Some(e) = exports(ctx, at) else {
            break ImportStatus::Unchecked;
        };
        let found = match (&wanted.name, wanted.ordinal) {
            (Some(n), _) => e.names.get(n),
            (None, Some(o)) => e.ordinals.get(&o),
            (None, None) => None,
        };
        let forward = match found {
            None => break ImportStatus::Missing,
            Some(None) => break ImportStatus::Found,
            Some(Some(forward)) => forward.clone(),
        };
        // (Round again: the loader refuses it.)
        if !seen.insert((at, forward.clone())) {
            break ImportStatus::Circular(forward);
        }
        if chain.len() >= MAX_FORWARDS {
            break ImportStatus::Unchecked;
        }
        // `DLL.Name` or `DLL.#ordinal`: the DLL, a dependency of this one.
        let Some((dll, what)) = forward.rsplit_once('.') else {
            break ImportStatus::Missing;
        };
        let (name, ordinal) = match what.strip_prefix('#') {
            Some(o) => (None, o.parse().ok()),
            None => (Some(what.to_string()), None),
        };
        let next = Import {
            name,
            ordinal,
            ..import.clone()
        };
        let dll = file_name(dll);
        let known = ctx.graph.modules[at].deps.iter().position(|d| {
            matches!(d.kind, DepKind::Forwarder | DepKind::DelayForwarder)
                && d.name.eq_ignore_ascii_case(&dll)
        });
        let d = known.unwrap_or_else(|| {
            let (module, _) = ctx.find(at, &dll, kind);
            let deps = &mut ctx.graph.modules[at].deps;
            deps.push(crate::Dep {
                name: dll,
                kind,
                module,
                imports: Vec::new(),
            });
            deps.len() - 1
        });
        chain.push((at, d, next.clone(), forward));
        at = ctx.graph.modules[at].deps[d].module;
        wanted = next;
        if ctx.loaded[at].is_none() {
            break if ctx.graph.modules[at].status.is_problem() {
                ImportStatus::Missing
            } else {
                ImportStatus::Unchecked
            };
        }
    };
    // Back along it: what each forwarder's came to. (Its own edge lists
    // what goes through it.)
    let mut status = end;
    for (module, d, next, forward) in chain.into_iter().rev() {
        let edge = &mut ctx.graph.modules[module].deps[d].imports;
        if edge.len() < MAX_IMPORTS
            && !edge
                .iter()
                .any(|x| x.name == next.name && x.ordinal == next.ordinal)
        {
            edge.push(Import {
                status: status.clone(),
                ..next
            });
        }
        status = match status {
            ImportStatus::Missing | ImportStatus::Broken(_) => ImportStatus::Broken(forward),
            ImportStatus::Circular(_) => ImportStatus::Circular(forward),
            // (Its DLL wasn't looked for.)
            ImportStatus::Unchecked | ImportStatus::Unfollowed(_) => {
                ImportStatus::Unfollowed(forward)
            }
            ImportStatus::Found | ImportStatus::Forwarded(_) => ImportStatus::Forwarded(forward),
        };
    }
    status
}

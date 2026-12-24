//! What a module exports, and which modules use each: what an image's
//! imports come to, the other way round.

use std::collections::{HashMap, HashSet};
use std::path::Path;

use turbonop_image::{ExportTarget, Format, ImageView as _};

use crate::{Ctx, DepKind, Import, Loaded, dotnet, elf, macho};

/// A module's exports.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Exports {
    /// The module (an index into [`Graph::modules`](crate::Graph::modules)).
    pub module: usize,
    /// In its table's order.
    pub list: Vec<Exported>,
}

/// One symbol a module exports.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Exported {
    /// Its name (none: by ordinal only).
    pub name: Option<String>,
    pub ordinal: Option<u32>,
    /// Where it leads, if it is another module's (`DLL.Name`, `name of
    /// library`).
    pub forward: Option<String>,
    /// The modules that use it, of those read: none is no proof that
    /// nothing does (a program can look it up as it runs).
    pub used_by: Vec<usize>,
}

/// The module `name` is: a path, or a file's name (case aside where the
/// system's names are).
fn module(ctx: &Ctx<'_>, name: &str) -> Option<usize> {
    let any_case = matches!(ctx.format, Format::Pe | Format::MachO);
    let same = |a: &str| a == name || (any_case && a.eq_ignore_ascii_case(name));
    let modules = &ctx.graph.modules;
    modules
        .iter()
        .position(|m| m.status.path().is_some_and(|p| p == Path::new(name)))
        .or_else(|| modules.iter().position(|m| same(&m.name)))
        .or_else(|| {
            let mut deps = modules.iter().flat_map(|m| &m.deps);
            deps.find(|d| same(&d.name)).map(|d| d.module)
        })
}

/// The exports of the module `name` is, if it is one that was read.
pub(crate) fn exports(ctx: &Ctx<'_>, name: &str) -> Option<Exports> {
    let module = module(ctx, name)?;
    let image = ctx.loaded.get(module)?.as_ref().and_then(Loaded::image)?;
    // Who uses each, by name, and by ordinal.
    let mut names: HashMap<String, Vec<usize>> = HashMap::new();
    let mut ordinals: HashMap<u32, Vec<usize>> = HashMap::new();
    let mut seen = HashSet::new();
    let mut add = |user: usize, i: &Import| {
        if !seen.insert((user, i.name.clone(), i.ordinal)) {
            return;
        }
        match (&i.name, i.ordinal) {
            (Some(n), _) => names.entry(n.clone()).or_default().push(user),
            (None, Some(o)) => ordinals.entry(o.into()).or_default().push(user),
            (None, None) => {}
        }
    };
    if ctx.format == Format::Elf {
        // (Whichever module defines it first, not the one that was linked.)
        for (user, name) in elf::users(ctx, module) {
            add(
                user,
                &Import {
                    name: Some(name),
                    ordinal: None,
                    version: None,
                    weak: false,
                    status: crate::ImportStatus::Found,
                },
            );
        }
    } else {
        let own = image.exports().into_iter().filter_map(|e| e.name);
        let own: HashSet<Vec<u8>> = own.map(std::borrow::Cow::into_owned).collect();
        for (user, m) in ctx.graph.modules.iter().enumerate() {
            for d in &m.deps {
                for i in &d.imports {
                    let provider = match (&i.name, ctx.format) {
                        // (Perhaps another's that it exports again.)
                        (Some(n), Format::MachO) => macho::provider(ctx, d.module, n.as_bytes()),
                        _ => Some(d.module),
                    };
                    if provider != Some(module) {
                        continue;
                    }
                    // (A P/Invoke's: by the name it is found by.)
                    let real = match (&i.name, d.kind) {
                        (Some(n), DepKind::PlatformInvoke) => {
                            let names = dotnet::function_names(ctx, user, &d.name, n);
                            names.into_iter().find(|n| own.contains(n.as_bytes()))
                        }
                        _ => None,
                    };
                    match real {
                        Some(name) => add(
                            user,
                            &Import {
                                name: Some(name),
                                ..i.clone()
                            },
                        ),
                        None => add(user, i),
                    }
                }
            }
        }
    }
    let libraries = image.libraries();
    let users = |name: &str| names.get(name).cloned().unwrap_or_default();
    let mut list: Vec<Exported> = image
        .exports()
        .into_iter()
        .map(|e| {
            let name = e.name.map(|n| String::from_utf8_lossy(&n).into_owned());
            let ordinal = e.ordinal;
            let mut used_by = name.as_ref().map(|n| users(n)).unwrap_or_default();
            used_by.extend(ordinal.and_then(|o| ordinals.get(&o)).into_iter().flatten());
            used_by.sort_unstable();
            used_by.dedup();
            Exported {
                name,
                ordinal,
                forward: match e.target {
                    ExportTarget::Forwarder(f) => Some(String::from_utf8_lossy(f).into_owned()),
                    ExportTarget::Reexport { library, name } => {
                        let library = usize::try_from(library).ok().and_then(|l| {
                            let l = libraries.get(l.checked_sub(1)?)?;
                            Some(String::from_utf8_lossy(l.name))
                        });
                        Some(format!(
                            "{} of {}",
                            String::from_utf8_lossy(&name),
                            library.unwrap_or("another library".into())
                        ))
                    }
                    ExportTarget::Address(_) | ExportTarget::Index(_) => None,
                },
                used_by,
            }
        })
        .collect();
    // (An assembly's: its types.)
    let loaded = ctx.loaded.get(module)?.as_ref();
    let types = loaded.map(dotnet::exported_types).unwrap_or_default();
    list.extend(types.into_iter().map(|(name, forward)| Exported {
        used_by: users(&name),
        name: Some(name),
        ordinal: None,
        forward,
    }));
    Some(Exports { module, list })
}

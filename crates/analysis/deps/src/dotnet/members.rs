//! The types and functions that assemblies use of others and of native
//! libraries: whether each is there.

use std::collections::{HashMap, HashSet};

use super::assembly::{self, Identity, Reference, Spelling};
use crate::{Ctx, DepKind, Import, ImportStatus, Loaded};

/// The most type forwarders followed in a chain.
const MAX_FORWARDS: usize = 32;

/// Whether the native library `m` has the function `import`, which is that
/// at `at` of those `loader` declares to be in `library`.
pub(crate) fn look_up_function(
    ctx: &mut Ctx<'_>,
    (loader, library, at): (usize, &str, usize),
    m: usize,
    import: &Import,
) -> ImportStatus {
    let forwarder = DepKind::DelayForwarder;
    let Some(name) = &import.name else {
        return crate::pe::lookup(ctx, m, import, forwarder);
    };
    let function = functions(ctx, loader, library).get(at);
    let names = function.filter(|(n, _)| n == name);
    let names = names.map_or_else(|| vec![name.clone()], |(n, spelling)| spelling.names(n));
    for name in names {
        let asked = Import {
            name: Some(name),
            ..import.clone()
        };
        let status = crate::pe::lookup(ctx, m, &asked, forwarder);
        if status != ImportStatus::Missing {
            return status;
        }
    }
    // (32-bit x86: `_Name@8`, by the size of its arguments.)
    if crate::pe::has_decorated(ctx, m, name) {
        return ImportStatus::Found;
    }
    ImportStatus::Missing
}

/// The types that the assembly `loaded` has for others, in its tables'
/// order: each one's name, and where it is, if in another. None, for
/// another image.
pub(crate) fn exported_types(loaded: &Loaded) -> Vec<(String, Option<String>)> {
    let image = loaded.image();
    let types = image.as_ref().and_then(|i| assembly::types(i.pe()?));
    let types = types.unwrap_or_default().into_iter().filter(|t| t.public);
    types
        .map(|t| {
            let to = t.forwarded_to.map(|to| format!("{}.{}", to.name, t.name));
            (t.name, to)
        })
        .collect()
}

/// The functions that `loader` declares to be in `library`.
fn functions<'c>(ctx: &'c Ctx<'_>, loader: usize, library: &str) -> &'c [(String, Spelling)] {
    let assembly = ctx.dotnet.assemblies.get(&loader);
    let library = assembly.and_then(|a| a.libraries.iter().find(|l| l.name == library));
    library.map_or(&[], |l| &l.functions)
}

/// The names that the function `name`, that `loader` declares to be in
/// `library`, is looked up by, the first first.
pub(crate) fn function_names(
    ctx: &Ctx<'_>,
    loader: usize,
    library: &str,
    name: &str,
) -> Vec<String> {
    let functions = functions(ctx, loader, library).iter();
    let mut names: Vec<String> = Vec::new();
    for name in functions
        .filter(|(n, _)| *n == name)
        .flat_map(|(n, spelling)| spelling.names(n))
    {
        if !names.contains(&name) {
            names.push(name);
        }
    }
    names
}

/// Whether the assembly `m` has the type `import`, or forwards it to one
/// that has.
pub(crate) fn look_up_type(ctx: &mut Ctx<'_>, m: usize, import: &Import) -> ImportStatus {
    let Some(name) = &import.name else {
        return ImportStatus::Unchecked;
    };
    let mut at = m;
    let mut first: Option<String> = None;
    let mut seen = HashSet::from([m]);
    for _ in 0..MAX_FORWARDS {
        let Some(types) = types(ctx, at) else {
            return match first {
                Some(to) => ImportStatus::Unfollowed(to),
                None => ImportStatus::Unchecked,
            };
        };
        let forward = match (types.get(name), first.take()) {
            (Some(None), None) => return ImportStatus::Found,
            (Some(None), Some(to)) => return ImportStatus::Forwarded(to),
            (None, None) => return ImportStatus::Missing,
            (None, Some(to)) => return ImportStatus::Broken(to),
            (Some(Some(next)), to) => {
                let next = next.clone();
                first = Some(to.unwrap_or_else(|| format!("{}.{name}", next.name)));
                next
            }
        };
        let to = || first.clone().unwrap_or_default();
        // The assembly it is forwarded to, which this one refers to.
        let Some(next) = forwarded_to(ctx, at, &forward) else {
            return ImportStatus::Unfollowed(to());
        };
        if ctx.loaded[next].is_none() {
            return if ctx.graph.modules[next].status.is_problem() {
                ImportStatus::Broken(to())
            } else {
                ImportStatus::Unfollowed(to())
            };
        }
        if !seen.insert(next) {
            return ImportStatus::Circular(to());
        }
        at = next;
    }
    ImportStatus::Unchecked
}

/// The types module `m` has, read once.
fn types<'c>(ctx: &'c mut Ctx<'_>, m: usize) -> Option<&'c HashMap<String, Option<Identity>>> {
    if !ctx.dotnet.types.contains_key(&m) {
        let image = ctx.loaded[m].as_ref().and_then(Loaded::image);
        let types = image.as_ref().and_then(|i| assembly::types(i.pe()?))?;
        ctx.graph.modules[m].exports += types.iter().filter(|t| t.public).count();
        // (Of two of a name, the first.)
        let types = types.into_iter().rev().map(|t| (t.name, t.forwarded_to));
        let types: HashMap<String, Option<Identity>> = types.collect();
        ctx.dotnet.types.insert(m, types);
    }
    ctx.dotnet.types.get(&m)
}

/// The module that `m` forwards types to by `to`: a reference of its, added
/// to the graph if that of `m` weren't read.
fn forwarded_to(ctx: &mut Ctx<'_>, m: usize, to: &Identity) -> Option<usize> {
    let label = to.label();
    let deps = ctx.graph.modules[m].deps.iter();
    let known = deps
        .filter(|d| d.kind == DepKind::Reference)
        .find(|d| d.name == label);
    if let Some(dep) = known {
        return Some(dep.module);
    }
    let own = ctx.dotnet.assemblies.entry(m).or_default();
    if !own.references.iter().any(|r| r.to == *to) {
        own.references.push(Reference {
            to: to.clone(),
            types: Vec::new(),
        });
    }
    let (module, _) = ctx.find(m, &label, DepKind::Reference);
    ctx.graph.modules[m].deps.push(crate::Dep {
        name: label,
        kind: DepKind::Reference,
        module,
        imports: Vec::new(),
    });
    Some(module)
}

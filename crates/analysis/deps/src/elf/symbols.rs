//! Imports checked against exports, and versions.

use super::*;

/// An object's dynamic symbols: those it defines (each with the versions
/// it defines it at: `None` unversioned, and whether that's the default),
/// and those it doesn't (with the version it needs, and whether weak).
#[derive(Default)]
pub(super) struct Symbols {
    pub(super) defined: HashMap<String, Vec<(Option<String>, bool)>>,
    pub(super) undefined: Vec<(String, Option<String>, bool)>,
}

pub(super) fn symbols(elf: &Elf<'_>, image: Option<&ImageFile<'_>>) -> Symbols {
    let mut s = Symbols {
        defined: HashMap::new(),
        undefined: Vec::new(),
    };
    let Some(table) = elf
        .sections()
        .iter()
        .find(|t| t.kind == SectionType::DYNSYM)
    else {
        return s;
    };
    // (An object has no version tables.)
    let versions = image.map(ImageFile::symbol_versions).unwrap_or_default();
    for sym in elf.symbols_in(table) {
        if sym.name.is_empty() || sym.bind == SymbolBinding::LOCAL {
            continue;
        }
        let name = String::from_utf8_lossy(sym.name).into_owned();
        let v = versions.get(sym.index).copied().flatten();
        if sym.shndx == section_index::UNDEF {
            s.undefined.push((
                name,
                v.map(|v| String::from_utf8_lossy(v.name).into_owned()),
                sym.bind == SymbolBinding::WEAK,
            ));
        } else {
            // (Hidden ones aren't exported: `STV_HIDDEN`, `STV_INTERNAL`.)
            if matches!(
                sym.visibility,
                SymbolVisibility::INTERNAL | SymbolVisibility::HIDDEN
            ) {
                continue;
            }
            s.defined.entry(name).or_default().push((
                v.map(|v| String::from_utf8_lossy(v.name).into_owned()),
                v.is_none_or(|v| !v.hidden),
            ));
        }
    }
    s
}

/// Whether `s` defines `name` (in `version`, if it needs one): a
/// version's definition or an unversioned one; unversioned, the default.
pub(super) fn defines(s: &Symbols, name: &str, version: Option<&str>) -> bool {
    s.defined.get(name).is_some_and(|defs| match version {
        Some(v) => defs
            .iter()
            .any(|(dv, _)| dv.as_deref() == Some(v) || dv.is_none()),
        None => defs.iter().any(|(_, default)| *default),
    })
}

/// Which modules use what symbols of module `target`'s: those that need one
/// that no module loaded before it defines.
pub(crate) fn users(ctx: &Ctx<'_>, target: usize) -> Vec<(usize, String)> {
    let read = |m: usize| ctx.loaded.get(m)?.as_ref().and_then(symbols_of);
    let order = crate::process::startup(&ctx.graph);
    let Some(own) = read(target) else {
        return Vec::new();
    };
    let before: Vec<&Symbols> = order
        .iter()
        .take_while(|&&m| m != target)
        .filter_map(|&m| read(m))
        .collect();
    let mut out = Vec::new();
    for &m in &order {
        for (name, version, _) in read(m).into_iter().flat_map(|s| &s.undefined) {
            let version = version.as_deref();
            if m != target
                && defines(own, name, version)
                && !before.iter().any(|s| defines(s, name, version))
            {
                out.push((m, name.clone()));
            }
        }
    }
    out
}

/// Checks each object's undefined symbols against the objects loaded, in
/// load order (the global scope: the program's, then its libraries',
/// breadth first, the interpreter's too). And each symbol is an import
/// of the first of the object's own `DT_NEEDED` libraries that defines
/// it (as the linker resolved it: a library that defines none of them is
/// one `--as-needed` would have left out), whether every library was
/// found or not.
pub(crate) fn check(ctx: &mut Ctx<'_>) {
    let n = ctx.graph.modules.len();
    let suppressed = versions(ctx);
    // (Of the modules read, not of the graph: the graph is changed.)
    let all: Vec<Option<&Symbols>> = ctx
        .loaded
        .iter()
        .map(|l| l.as_ref().and_then(symbols_of))
        .collect();
    for m in 0..n {
        let Some(own) = &all[m] else { continue };
        for (name, version, weak) in &own.undefined {
            let deps = &mut ctx.graph.modules[m].deps;
            let by = deps.iter_mut().find(|d| {
                d.kind == DepKind::Needed
                    && all
                        .get(d.module)
                        .and_then(Option::as_ref)
                        .is_some_and(|s| defines(s, name, version.as_deref()))
            });
            if let Some(d) = by {
                d.imports.push(Import {
                    name: Some(name.clone()),
                    ordinal: None,
                    version: version.clone(),
                    weak: *weak,
                    status: ImportStatus::Found,
                });
            }
        }
    }
    // (With a library not found, what it would define isn't known. The .NET
    // application that a program is the host of is no library.)
    let own = ctx.graph.modules[0].deps.iter();
    let mut own = own.filter(|d| d.kind == DepKind::Application);
    let application = own.next().map(|d| d.module);
    let mut modules = ctx.graph.modules.iter().enumerate();
    if modules.any(|(i, m)| m.status.path().is_none() && Some(i) != application) {
        ctx.graph
            .notes
            .push("symbols weren't checked: not every library was found".into());
        for m in 0..n {
            if let Some(s) = &all[m] {
                ctx.graph.modules[m].exports = s.defined.len();
            }
        }
        return;
    }
    for m in 0..n {
        let Some(own) = &all[m] else { continue };
        ctx.graph.modules[m].exports = own.defined.len();
        let mut missing = Vec::new();
        for (name, version, weak) in &own.undefined {
            // (A version said missing already.)
            if *weak
                || version
                    .as_ref()
                    .is_some_and(|v| suppressed.contains(&(m, v.clone())))
            {
                continue;
            }
            let found = all.iter().enumerate().any(|(o, s)| {
                o != m
                    && s.as_ref()
                        .is_some_and(|s| defines(s, name, version.as_deref()))
            });
            if !found {
                missing.push(Import {
                    name: Some(name.clone()),
                    ordinal: None,
                    version: version.clone(),
                    weak: false,
                    status: ImportStatus::Missing,
                });
            }
        }
        ctx.graph.modules[m].unresolved = missing;
    }
}

/// Checks what module `first`, and those after it, need of the others:
/// loaded by name as the program runs, or by what is.
pub(crate) fn check_loaded_later(ctx: &mut Ctx<'_>, first: usize) {
    let count = ctx.graph.modules.len();
    for m in first..count {
        // (What it finds its symbols in: what the program started with, and
        // what it loads itself.)
        let mut scope: Vec<usize> = ctx.started.iter().copied().collect();
        let mut seen = ctx.started.clone();
        let mut queue = std::collections::VecDeque::from([m]);
        seen.insert(m);
        while let Some(o) = queue.pop_front() {
            scope.push(o);
            let deps = ctx.graph.modules[o].deps.iter();
            let deps = deps.filter(|d| !d.kind.later()).map(|d| d.module);
            queue.extend(deps.filter(|d| seen.insert(*d)));
        }
        scope.sort_unstable();
        let all: Vec<Option<&Symbols>> = scope
            .iter()
            .map(|&o| ctx.loaded[o].as_ref().and_then(symbols_of))
            .collect();
        // (Loaded by another library, it finds that one's too: not known
        // here to be missing.)
        let told = scope.iter().zip(&all).all(|(_, s)| s.is_some())
            && ctx.parent[m].is_none_or(|p| ctx.started.contains(&p));
        let Some(own) = ctx.loaded[m].as_ref().and_then(symbols_of) else {
            continue;
        };
        let mut found = Vec::new();
        let mut missing = Vec::new();
        for (name, version, weak) in &own.undefined {
            let import = |status| Import {
                name: Some(name.clone()),
                ordinal: None,
                version: version.clone(),
                weak: *weak,
                status,
            };
            let version = version.as_deref();
            let of = |d: &crate::Dep| {
                d.kind == DepKind::Needed
                    && ctx.loaded[d.module]
                        .as_ref()
                        .and_then(symbols_of)
                        .is_some_and(|s| defines(s, name, version))
            };
            if let Some(d) = ctx.graph.modules[m].deps.iter().position(of) {
                found.push((d, import(ImportStatus::Found)));
            } else if told
                && !weak
                && !scope
                    .iter()
                    .zip(&all)
                    .any(|(&o, s)| o != m && s.is_some_and(|s| defines(s, name, version)))
            {
                missing.push(import(ImportStatus::Missing));
            }
        }
        let module = &mut ctx.graph.modules[m];
        for (d, import) in found {
            module.deps[d].imports.push(import);
        }
        module.unresolved = missing;
    }
}

/// How many symbols module `m` exports.
pub(crate) fn exports_count(ctx: &Ctx<'_>, m: usize) -> usize {
    let symbols = ctx.loaded.get(m).and_then(|l| symbols_of(l.as_ref()?));
    symbols.map_or(0, |s| s.defined.len())
}

/// Whether module `m` defines `symbol`; `None` if it wasn't read.
pub(crate) fn has_symbol(ctx: &Ctx<'_>, m: usize, symbol: &str) -> Option<bool> {
    let symbols = ctx.loaded.get(m)?.as_ref().and_then(symbols_of)?;
    Some(defines(symbols, symbol, None))
}

/// Checks the versions each object needs of its libraries against those
/// they define, as glibc does before it runs anything (musl doesn't): the
/// (module, version) pairs missing.
pub(super) fn versions(ctx: &mut Ctx<'_>) -> Vec<(usize, String)> {
    let mut missing = Vec::new();
    if rules(ctx) != Rules::Glibc {
        return missing;
    }
    let text = |b: &[u8]| String::from_utf8_lossy(b).into_owned();
    // What each defines: none, an object without versions.
    let defined: Vec<Vec<String>> = ctx
        .loaded
        .iter()
        .map(|l| {
            l.as_ref()
                .and_then(Loaded::image)
                .and_then(|i| {
                    Some(
                        i.elf_image()?
                            .version_definitions()
                            .iter()
                            .map(|d| text(d.name))
                            .collect(),
                    )
                })
                .unwrap_or_default()
        })
        .collect();
    let mut problems = Vec::new();
    for m in 0..ctx.graph.modules.len() {
        let Some(image) = ctx.loaded[m].as_ref().and_then(Loaded::image) else {
            continue;
        };
        let Some(image) = image.elf_image() else {
            continue;
        };
        let needs = image.version_needs();
        for need in &needs {
            let file = text(need.file);
            let Some(&provider) = ctx.elf.names.get(&file) else {
                continue;
            };
            let name = |i: usize| ctx.graph.modules[i].name.clone();
            if defined[provider].is_empty() {
                problems.push(crate::Problem {
                    severity: crate::Severity::Warning,
                    module: m,
                    message: format!(
                        "{} needs versions of {file}, and {} has none: glibc warns, and takes \
                         its symbols as they are",
                        name(m),
                        name(provider)
                    ),
                    symbols: Vec::new(),
                });
                continue;
            }
            for v in &need.versions {
                let version = text(v.name);
                if defined[provider].contains(&version) {
                    continue;
                }
                let weak = v.flags & turbonop_elf_image::versions::VER_FLG_WEAK != 0;
                problems.push(crate::Problem {
                    severity: if weak {
                        crate::Severity::Warning
                    } else {
                        crate::Severity::Error
                    },
                    module: m,
                    message: format!(
                        "{} needs version {version} of {file}, which {} doesn't define",
                        name(m),
                        name(provider)
                    ),
                    symbols: Vec::new(),
                });
                missing.push((m, version));
            }
        }
        // Relative relocations packed (DT_RELR): glibc wants the object to
        // say so in what it needs of the C library.
        let libc = needs.iter().find(|n| n.file == b"libc.so.6");
        if let Some(libc) = libc
            && image.dynamic().iter().any(|d| d.tag == DynamicTag::RELR)
            && !libc.versions.iter().any(|v| v.name == RELR_VERSION)
        {
            problems.push(crate::Problem {
                severity: crate::Severity::Error,
                module: m,
                message: format!(
                    "{} has packed relocations (DT_RELR) but doesn't need {}, without which \
                     glibc refuses it",
                    ctx.graph.modules[m].name,
                    String::from_utf8_lossy(RELR_VERSION)
                ),
                symbols: Vec::new(),
            });
        }
    }
    ctx.graph.problems.extend(problems);
    missing
}

/// The version an object with `DT_RELR` needs of glibc.
pub(super) const RELR_VERSION: &[u8] = b"GLIBC_ABI_DT_RELR";

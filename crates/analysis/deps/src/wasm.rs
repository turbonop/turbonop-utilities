//! A WebAssembly module's dependencies: the modules its imports are from
//! (each with what it imports of it), and the shared libraries its
//! `dylink.0` section says it needs (Emscripten's dynamic linking).
//!
//! An import's module is the host's (its runtime's, or JavaScript's: `env`,
//! `wasi_snapshot_preview1`) unless a module of its name is beside the one
//! importing it (`name` or `name.wasm`), as a component's or a bundler's
//! are; a needed library is looked for there and in the directories given.

use std::path::PathBuf;

use turbonop_image::AnyImage;

use crate::order::{Searched, Step, Taken};
use crate::search::Reject;
use turbonop_image::ImageView as _;

use crate::{Ctx, DepKind, Found, Import, ImportStatus, Resolved, Status, Wanted};

/// Module `m`, as read.
fn module<'c>(ctx: &'c Ctx<'_>, m: usize) -> Option<AnyImage<'c>> {
    ctx.loaded.get(m)?.as_ref()?.image()
}

/// Whether module `m` is a WASI command (by its `_start`).
pub(crate) fn is_command(ctx: &Ctx<'_>, m: usize) -> bool {
    module(ctx, m)
        .as_ref()
        .and_then(AnyImage::wasm)
        .is_some_and(|w| w.exports().iter().any(|e| e.name == b"_start"))
}

/// Module `m`'s imports' modules (each once, in the order first imported
/// from, with what it imports), then its needed libraries.
pub(crate) fn wanted(ctx: &mut Ctx<'_>, m: usize) -> Vec<Wanted> {
    let image = module(ctx, m);
    let Some(module) = image.as_ref().and_then(AnyImage::wasm) else {
        return Vec::new();
    };
    let mut out: Vec<Wanted> = Vec::new();
    for i in module.imports() {
        let name = String::from_utf8_lossy(i.module).into_owned();
        let import = Import {
            name: Some(String::from_utf8_lossy(i.field).into_owned()),
            ordinal: None,
            version: None,
            weak: false,
            status: ImportStatus::Unchecked,
        };
        match out
            .iter_mut()
            .find(|w| w.kind == DepKind::Import && w.name == name)
        {
            Some(w) => w.imports.push(import),
            None => out.push(Wanted {
                name,
                kind: DepKind::Import,
                imports: vec![import],
            }),
        }
    }
    out.extend(module.needed().into_iter().map(|n| Wanted {
        name: String::from_utf8_lossy(n).into_owned(),
        kind: DepKind::Needed,
        imports: Vec::new(),
    }));
    out
}

/// The steps of a search.
const STEPS: [Step; 2] = [Step::Beside, Step::Given];

/// The directory module `m` is in.
fn directory(ctx: &Ctx<'_>, m: usize) -> PathBuf {
    let path = ctx.graph.modules[m].status.path();
    path.and_then(std::path::Path::parent)
        .map_or_else(|| ctx.root_dir.clone(), std::path::Path::to_path_buf)
}

/// Where the image's imports' modules were looked for.
pub(crate) fn searched(ctx: &Ctx<'_>) -> Vec<Searched> {
    let steps = ctx.steps(&STEPS).into_iter();
    steps
        .map(|taken| match taken {
            Taken::Directory(d) => Searched {
                step: None,
                directories: vec![d],
            },
            Taken::Own(step) => Searched {
                step: Some(step),
                directories: match step {
                    Step::Beside => vec![directory(ctx, 0)],
                    _ => ctx.options.dirs.clone(),
                },
            },
        })
        .collect()
}

/// How many symbols module `m` exports.
pub(crate) fn exports_count(ctx: &Ctx<'_>, m: usize) -> usize {
    module(ctx, m).map_or(0, |i| i.exports().len())
}

/// Whether module `m` exports `symbol`; `None` if it wasn't read.
pub(crate) fn has_symbol(ctx: &Ctx<'_>, m: usize, symbol: &str) -> Option<bool> {
    let image = module(ctx, m)?;
    let mut exports = image.exports().into_iter();
    Some(exports.any(|e| e.name.as_deref() == Some(symbol.as_bytes())))
}

/// Where `name` is, as `loader` names it: beside it (`name`, and for an
/// import's module `name.wasm`), then in the directories given; else the
/// host's (an import's module), or missing (a needed library).
pub(crate) fn resolve(ctx: &mut Ctx<'_>, loader: usize, name: &str, kind: DepKind) -> Resolved {
    // (A module's name is any string: a path's only if it's a file's.)
    let file = name.rsplit(['/', '\\']).next().unwrap_or(name);
    if file.is_empty() || name.contains('\0') || file == "." || file == ".." {
        return Resolved::Other(Status::Missing { tried: Vec::new() });
    }
    let dir = directory(ctx, loader);
    let mut names = vec![file.to_string()];
    if kind == DepKind::Import && !file.ends_with(".wasm") {
        names.push(format!("{file}.wasm"));
    }
    let mut candidates: Vec<(PathBuf, Found)> = Vec::new();
    for taken in ctx.steps(&STEPS) {
        let (directories, how) = match taken {
            Taken::Directory(d) => (vec![d], Found::OrderDir),
            Taken::Own(Step::Beside) => (vec![dir.clone()], Found::AppDir),
            Taken::Own(_) => (ctx.options.dirs.clone(), Found::SearchDir),
        };
        for d in directories {
            candidates.extend(names.iter().map(|n| (d.join(n), how)));
        }
    }
    let mut tried = Vec::new();
    for (path, how) in candidates {
        if tried.contains(&path) {
            continue;
        }
        match ctx.search.open(&path) {
            Ok(loaded) => return Resolved::File { path, how, loaded },
            Err(Reject::Absent) => {}
            // (A file of the name that isn't a module isn't the import's.)
            Err(Reject::WrongArch(_) | Reject::Unreadable(_) | Reject::NotAnImage(_))
                if kind == DepKind::Import => {}
            Err(Reject::WrongArch(arch)) => {
                return Resolved::Other(Status::WrongArch { path, arch });
            }
            Err(Reject::Unreadable(why) | Reject::NotAnImage(why)) => {
                return Resolved::Other(Status::Unreadable { path, why });
            }
        }
        tried.push(path);
    }
    Resolved::Other(if kind == DepKind::Import {
        Status::Host
    } else {
        Status::Missing { tried }
    })
}

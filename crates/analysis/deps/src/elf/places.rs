//! The places a library is looked for, in their order.

use super::configuration::ld_so_conf;
use super::*;

/// Where a library may be.
pub(super) enum Place {
    Directory(PathBuf, Found),
    Cache,
    /// Loaded already.
    Loaded,
}

impl Place {
    /// The step of a search it is of.
    pub(super) fn step(&self) -> Step {
        match self {
            Place::Directory(_, Found::Rpath) => Step::Rpath,
            Place::Directory(_, Found::Runpath) => Step::Runpath,
            Place::Directory(_, Found::SearchDir) => Step::Given,
            Place::Directory(_, Found::DefaultDir) => Step::BuiltIn,
            Place::Directory(..) | Place::Cache => Step::Cache,
            Place::Loaded => Step::Loaded,
        }
    }
}

/// Where a library `m` needs is looked for, in order: by its C library's
/// rules, or as the order given has them.
pub(super) fn places(ctx: &mut Ctx<'_>, m: usize) -> Vec<Place> {
    let mut own = match rules(ctx) {
        Rules::Musl => musl_places(ctx, m),
        Rules::Glibc => glibc_places(ctx, m),
        Rules::Bionic => android::places(ctx, m),
    };
    if ctx.options.order.is_none() {
        // (What is loaded already was asked for first: see `already`.)
        return own;
    }
    own.insert(0, Place::Loaded);
    let mut steps: Vec<Step> = Vec::new();
    for place in &own {
        if !steps.contains(&place.step()) {
            steps.push(place.step());
        }
    }
    let mut out = Vec::new();
    for taken in ctx.steps(&steps) {
        match taken {
            Taken::Directory(d) => out.push(Place::Directory(d, Found::OrderDir)),
            Taken::Own(step) => {
                let (these, rest) = own.into_iter().partition(|p| p.step() == step);
                out.extend::<Vec<Place>>(these);
                own = rest;
            }
        }
    }
    out
}

/// Where the program's needed libraries were looked for.
pub(crate) fn searched(ctx: &mut Ctx<'_>) -> Vec<Searched> {
    let cache = rooted(ctx, "/etc/ld.so.cache");
    let mut out: Vec<Searched> = Vec::new();
    let mut add = |step: Option<Step>, directory: Option<PathBuf>| {
        let last = out.last_mut().filter(|s| s.step == step && step.is_some());
        match last {
            Some(last) => last.directories.extend(directory),
            None => out.push(Searched {
                step,
                directories: directory.into_iter().collect(),
            }),
        }
    };
    if ctx.options.order.is_none() {
        add(Some(Step::Loaded), None);
    }
    for place in places(ctx, 0) {
        let step = Some(place.step());
        match place {
            Place::Directory(d, Found::OrderDir) => add(None, Some(d)),
            Place::Directory(d, _) => add(step, Some(d)),
            Place::Cache => add(step, cache.clone()),
            Place::Loaded => add(step, None),
        }
    }
    out
}

/// The run paths `m`'s libraries are looked for in, by glibc's rules:
/// `DT_RPATH`s, and `m`'s own `DT_RUNPATH`.
pub(super) fn run_paths(ctx: &mut Ctx<'_>, m: usize) -> (Vec<PathBuf>, Vec<PathBuf>) {
    let runpath = file(ctx, m)
        .map(|f| f.dynamic.runpath.clone())
        .unwrap_or_default();
    let mut rpaths = Vec::new();
    // DT_RPATH: the loader's, then its loaders' (but none if the loader has
    // a DT_RUNPATH; and none of an object that has one).
    if runpath.is_empty() {
        for o in loaders(ctx, m) {
            let own = file(ctx, o)
                .map(|f| &f.dynamic)
                .filter(|d| d.runpath.is_empty())
                .map(|d| d.rpath.clone())
                .unwrap_or_default();
            rpaths.extend(own.iter().filter_map(|r| expand(ctx, o, r)));
        }
        // (Last, the program's, where it isn't the root.)
        if let Some(p) = ctx.elf.program.take() {
            if p.dynamic.runpath.is_empty() {
                let own = p.dynamic.rpath.iter();
                rpaths.extend(own.filter_map(|r| expand_from(ctx, p.origin.as_deref(), r)));
            }
            ctx.elf.program = Some(p);
        }
    }
    let runpaths = runpath.iter().filter_map(|r| expand(ctx, m, r)).collect();
    (rpaths, runpaths)
}

/// Module `m`, what loaded it, and so on to the program.
pub(super) fn loaders(ctx: &Ctx<'_>, m: usize) -> Vec<usize> {
    let mut out = Vec::new();
    let mut at = Some(m);
    while let Some(o) = at
        && out.len() < 64
    {
        out.push(o);
        at = ctx.parent.get(o).copied().flatten();
    }
    out
}

/// Where glibc looks for a library `m` needs, in order.
pub(super) fn glibc_places(ctx: &mut Ctx<'_>, m: usize) -> Vec<Place> {
    let (rpaths, runpaths) = run_paths(ctx, m);
    let place = |how: Found| move |d: PathBuf| Place::Directory(d, how);
    let mut out: Vec<Place> = rpaths.into_iter().map(place(Found::Rpath)).collect();
    out.extend(
        ctx.options
            .dirs
            .iter()
            .cloned()
            .map(place(Found::SearchDir)),
    );
    out.extend(runpaths.into_iter().map(place(Found::Runpath)));
    if cache(ctx).is_some() {
        out.push(Place::Cache);
    } else {
        out.extend(ld_so_conf(ctx).into_iter().map(place(Found::LdSoConf)));
    }
    if !file(ctx, m).is_some_and(|f| f.dynamic.no_defaults) {
        let dirs = built_in(ctx);
        out.extend(
            dirs.iter()
                .filter_map(|d| rooted(ctx, d))
                .map(place(Found::DefaultDir)),
        );
    }
    out
}

/// Where musl looks for a library `m` needs, in order.
pub(super) fn musl_places(ctx: &mut Ctx<'_>, m: usize) -> Vec<Place> {
    let place = |how: Found| move |d: PathBuf| Place::Directory(d, how);
    let mut out: Vec<Place> = ctx
        .options
        .dirs
        .iter()
        .cloned()
        .map(place(Found::SearchDir))
        .collect();
    let program = ctx.elf.program.take();
    let objects: Vec<(Option<PathBuf>, Dynamic)> = loaders(ctx, m)
        .into_iter()
        .filter_map(|o| Some((origin(ctx, o), file(ctx, o)?.dynamic.clone())))
        .chain(
            program
                .iter()
                .map(|p| (p.origin.clone(), p.dynamic.clone())),
        )
        .collect();
    ctx.elf.program = program;
    for (origin, d) in &objects {
        // (Either tag, alike.)
        let (path, how) = if d.runpath.is_empty() {
            (d.rpath.clone(), Found::Rpath)
        } else {
            (d.runpath.clone(), Found::Runpath)
        };
        // (One with a token it doesn't know is no path at all.)
        let known = |r: &String| {
            !r.replace("${ORIGIN}", "")
                .replace("$ORIGIN", "")
                .contains('$')
        };
        if path.iter().all(known) {
            out.extend(
                path.iter()
                    .filter(|r| !r.is_empty())
                    .filter_map(|r| expand_from(ctx, origin.as_deref(), r))
                    .map(place(how)),
            );
        }
    }
    // Its own file of directories, else those built in.
    let program = ctx.elf.program.as_ref();
    let named = file(ctx, 0)
        .and_then(|f| f.dynamic.interp.clone())
        .or_else(|| program?.dynamic.interp.clone())
        .and_then(|i| {
            let name = i.rsplit('/').next()?;
            let machine = name.strip_prefix("ld-musl-")?.strip_suffix(".so.1")?;
            let prefix = i.strip_suffix(name)?.strip_suffix("/lib/")?;
            rooted(ctx, &format!("{prefix}/etc/ld-musl-{machine}.path"))
        })
        .and_then(|p| read_text(ctx, &p));
    let dirs = match named {
        Some(text) => text
            .split([':', '\n'])
            .filter(|d| !d.is_empty())
            .take(MAX_DIRS)
            .map(str::to_string)
            .collect(),
        None => built_in(ctx),
    };
    out.extend(
        dirs.iter()
            .filter_map(|d| rooted(ctx, d))
            .map(place(Found::DefaultDir)),
    );
    out
}

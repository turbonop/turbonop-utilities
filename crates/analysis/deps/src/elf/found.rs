//! A library looked for: what was tried, and what was found.

use super::configuration::LEVELS;
use super::*;

/// What became of one candidate file.
pub(super) enum Tried {
    /// It is the library.
    Library(Box<Loaded>),
    /// The search goes on.
    Next,
    /// The search ends there, without one.
    Stop(Status),
}

/// A search under way: the paths tried, and the first file that was there
/// but not one to load.
#[derive(Default)]
pub(super) struct Attempt {
    pub(super) tried: Vec<PathBuf>,
    pub(super) other: Option<Status>,
}

impl Attempt {
    pub(super) fn open(&mut self, ctx: &Ctx<'_>, rules: Rules, path: &Path) -> Tried {
        if self.tried.iter().any(|t| t == path) {
            return Tried::Next;
        }
        let rejected = match ctx.search.open(&ctx.linked(path)) {
            Ok(loaded) => {
                let (own, root) = (loaded.arch.as_ref(), ctx.search.arch.as_ref());
                let other = own.zip(root).filter(|_| rules == Rules::Glibc);
                match other.and_then(|(own, root)| Some((own, own.other_abi(root)?))) {
                    None => return Tried::Library(Box::new(loaded)),
                    Some((own, abi)) => Reject::WrongArch(format!("{} ({abi})", own.name)),
                }
            }
            Err(r) => r,
        };
        self.tried.push(path.to_path_buf());
        let path = path.to_path_buf();
        match rejected {
            Reject::Absent => Tried::Next,
            Reject::WrongArch(arch) => {
                let status = Status::WrongArch { path, arch };
                // (musl doesn't look: it loads it, and goes wrong.)
                if rules == Rules::Musl {
                    return Tried::Stop(status);
                }
                self.other.get_or_insert(status);
                Tried::Next
            }
            Reject::Unreadable(why) => {
                self.other.get_or_insert(Status::Unreadable { path, why });
                Tried::Next
            }
            Reject::NotAnImage(why) => Tried::Stop(Status::Unreadable {
                path,
                why: format!("{why}: the loader stops there"),
            }),
        }
    }
}

/// Where `name` is, as `loader` loads it.
pub(crate) fn resolve(ctx: &mut Ctx<'_>, loader: usize, name: &str, kind: DepKind) -> Resolved {
    if name.is_empty() || name.contains('\0') {
        return Resolved::Other(Status::Missing { tried: Vec::new() });
    }
    let rules = rules(ctx);
    let mut attempt = Attempt::default();
    if kind == DepKind::RunTime && name.contains('/') && !name.starts_with(['/', '$']) {
        return Resolved::Other(Status::Unknown {
            why: "it is named by a path from the current directory, which is the process's".into(),
        });
    }
    if rules == Rules::Bionic && kind != DepKind::Interpreter {
        return android::resolve(ctx, loader, name);
    }
    // A path: as named (an absolute one under the system root).
    if kind == DepKind::Interpreter || name.contains('/') {
        let path = if rules == Rules::Musl || kind == DepKind::Interpreter {
            if name.starts_with('/') {
                rooted(ctx, name)
            } else {
                Some(ctx.root_dir.join(name))
            }
        } else {
            expand(ctx, loader, name)
        };
        let Some(path) = path else {
            // (With a system's files: a token in it that is nothing there.)
            return Resolved::Other(if ctx.sysroot.is_some() {
                Status::Missing { tried: Vec::new() }
            } else {
                Status::Unsearched
            });
        };
        return match attempt.open(ctx, rules, &path) {
            Tried::Library(loaded) => Resolved::File {
                path,
                how: Found::Path,
                loaded: *loaded,
            },
            Tried::Stop(status) => Resolved::Other(status),
            Tried::Next => Resolved::Other(attempt.other.unwrap_or(Status::Missing {
                tried: attempt.tried,
            })),
        };
    }
    let places = places(ctx, loader);
    let levels = match rules {
        Rules::Glibc => levels(ctx),
        Rules::Musl | Rules::Bionic => Vec::new(),
    };
    for place in places {
        let candidates: Vec<(PathBuf, Found)> = match place {
            Place::Directory(dir, how) => levels
                .iter()
                .map(|l| (dir.join("glibc-hwcaps").join(l).join(name), how))
                .chain([(dir.join(name), how)])
                .collect(),
            Place::Cache => in_cache(ctx, loader, name, &levels)
                .map(|p| (p, Found::Cache))
                .into_iter()
                .collect(),
            Place::Loaded => {
                if let Some(m) = already(ctx, loader, name, kind) {
                    return Resolved::Module(m);
                }
                continue;
            }
        };
        for (path, how) in candidates {
            match attempt.open(ctx, rules, &path) {
                Tried::Library(loaded) => {
                    if how == Found::LdSoConf {
                        ctx.note(
                            "the system root has no /etc/ld.so.cache: what is in ld.so.conf's \
                             directories is found only once ldconfig has been run"
                                .into(),
                        );
                    }
                    return Resolved::File {
                        path,
                        how,
                        loaded: *loaded,
                    };
                }
                Tried::Stop(status) => return Resolved::Other(status),
                Tried::Next => {}
            }
        }
    }
    Resolved::Other(attempt.other.unwrap_or(if ctx.sysroot.is_none() {
        Status::Unsearched
    } else {
        Status::Missing {
            tried: attempt.tried,
        }
    }))
}

/// The file the cache has for `name`, for the highest of `levels` it has
/// one of. (Only that one: if it is gone, the loader goes on to the
/// default directories, not to the cache's next.)
pub(super) fn in_cache(
    ctx: &mut Ctx<'_>,
    loader: usize,
    name: &str,
    levels: &[&str],
) -> Option<PathBuf> {
    let all = cache(ctx)?;
    // (The kind of what this program can load: the first of the cache that
    // it can.)
    let mut kinds: Vec<u32> = Vec::new();
    let mut own = None;
    for l in &all {
        if kinds.contains(&l.kind) {
            continue;
        }
        let Some(path) = rooted(ctx, &l.path) else {
            continue;
        };
        match ctx.search.open(&ctx.linked(&path)) {
            Ok(_) => {
                own = Some(l.kind);
                break;
            }
            // (A file gone says nothing of its kind.)
            Err(Reject::Absent) => {}
            Err(_) => kinds.push(l.kind),
        }
    }
    let own = own?;
    let defaults: Vec<String> = if file(ctx, loader).is_some_and(|f| f.dynamic.no_defaults) {
        built_in(ctx)
    } else {
        Vec::new()
    };
    let found: Vec<&Cached> = all
        .iter()
        .filter(|l| l.name == name && l.kind == own)
        .filter(|l| {
            !defaults
                .iter()
                .any(|d| l.path.rsplit_once('/').is_some_and(|(dir, _)| dir == d))
        })
        .collect();
    let best = levels
        .iter()
        .find_map(|level| found.iter().find(|l| l.level.as_deref() == Some(*level)))
        .or_else(|| found.iter().find(|l| l.level.is_none()))?;
    rooted(ctx, &best.path)
}

/// The files a processor of a higher level would load instead of module
/// `m`, found in `dir` or by the cache: (the level, the file).
pub(crate) fn for_other_processors(ctx: &mut Ctx<'_>, m: usize) -> Vec<(String, PathBuf)> {
    if rules(ctx) != Rules::Glibc {
        return Vec::new();
    }
    let Status::Found { path, how } = ctx.graph.modules[m].status.clone() else {
        return Vec::new();
    };
    if matches!(how, Found::Root | Found::Path) {
        return Vec::new();
    }
    let (Some(dir), Some(name)) = (path.parent(), path.file_name()) else {
        return Vec::new();
    };
    let have = levels(ctx).len();
    let hwcaps = dir.join("glibc-hwcaps");
    if !hwcaps.is_dir() {
        return Vec::new();
    }
    LEVELS
        .iter()
        .flat_map(|names| names.iter().skip(have))
        .map(|level| ((*level).to_string(), hwcaps.join(level).join(name)))
        .filter(|(_, p)| ctx.search.open(&ctx.linked(p)).is_ok())
        .collect()
}

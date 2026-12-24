//! What the system says of where libraries are: glibc's cache and its
//! configuration, the directories built into a loader, and those of the
//! processor's levels.

use super::*;

/// The most of a system's text file read.
pub(super) const MAX_TEXT: u64 = 1 << 20;

/// The text of the system's file at `path`.
pub(super) fn read_text(ctx: &Ctx<'_>, path: &Path) -> Option<String> {
    use std::io::Read as _;
    let path = ctx.linked(path);
    // (No pipe or device.)
    if !path.is_file() {
        return None;
    }
    let mut text = Vec::new();
    std::fs::File::open(path)
        .ok()?
        .take(MAX_TEXT)
        .read_to_end(&mut text)
        .ok()?;
    Some(String::from_utf8_lossy(&text).into_owned())
}

/// The directories `/etc/ld.so.conf` names (its includes' too), under the
/// system root.
pub(super) fn ld_so_conf(ctx: &mut Ctx<'_>) -> Vec<PathBuf> {
    if let Some(dirs) = &ctx.elf.conf {
        return dirs.clone();
    }
    let mut out = Vec::new();
    let mut files: Vec<(PathBuf, usize)> = rooted(ctx, "/etc/ld.so.conf")
        .map(|p| (p, 0))
        .into_iter()
        .collect();
    let mut read = 0;
    while let Some((file, depth)) = files.pop() {
        read += 1;
        if read > MAX_DIRS {
            break;
        }
        let Some(text) = read_text(ctx, &file) else {
            continue;
        };
        let mut included = Vec::new();
        for line in text.lines() {
            let line = line.split('#').next().unwrap_or("").trim();
            if let Some(patterns) = line
                .strip_prefix("include")
                .filter(|p| p.starts_with([' ', '\t']))
            {
                if depth >= 8 {
                    continue;
                }
                for pattern in patterns.split_whitespace() {
                    included.extend(
                        matching(ctx, &file, pattern)
                            .into_iter()
                            .map(|f| (f, depth + 1)),
                    );
                }
            } else if line.starts_with('/')
                && out.len() < MAX_DIRS
                && let Some(d) = rooted(ctx, line)
            {
                out.push(d);
            }
        }
        files.extend(included.into_iter().rev());
    }
    ctx.elf.conf = Some(out.clone());
    out
}

/// The files an `include` of the configuration file `from` names:
/// `dir/*.conf` (a glob of one `*`, in the file name), from the root or
/// beside it.
pub(super) fn matching(ctx: &Ctx<'_>, from: &Path, pattern: &str) -> Vec<PathBuf> {
    let path = if pattern.starts_with('/') {
        rooted(ctx, pattern)
    } else {
        from.parent().map(|d| d.join(pattern))
    };
    let Some(path) = path else { return Vec::new() };
    let (Some(dir), Some(name)) = (path.parent(), path.file_name()) else {
        return Vec::new();
    };
    let name = name.to_string_lossy();
    let Some((head, tail)) = name.split_once('*') else {
        return vec![path];
    };
    let mut matched: Vec<PathBuf> = std::fs::read_dir(ctx.linked(dir))
        .map(|rd| {
            rd.flatten()
                .take(MAX_DIRS)
                .map(|e| e.path())
                .filter(|f| {
                    let n = f
                        .file_name()
                        .map(|n| n.to_string_lossy().into_owned())
                        .unwrap_or_default();
                    n.starts_with(head)
                        && n.ends_with(tail)
                        && n.len() >= head.len() + tail.len()
                        && (!n.starts_with('.') || head.starts_with('.'))
                })
                .collect()
        })
        .unwrap_or_default();
    matched.sort();
    matched
}

/// The libraries of `/etc/ld.so.cache`, if there is one.
pub(super) fn cache(ctx: &mut Ctx<'_>) -> Option<Vec<Cached>> {
    if ctx.elf.cache.is_none() {
        let text = |b: &[u8]| String::from_utf8_lossy(b).into_owned();
        let read = rooted(ctx, "/etc/ld.so.cache")
            .map(|p| ctx.linked(&p))
            .filter(|p| p.is_file())
            .and_then(|p| turbonop_mmap::Mmap::open_named(&p).ok())
            .and_then(|map| {
                Some(
                    ld_cache::libraries(&map)?
                        .into_iter()
                        .map(|l| Cached {
                            name: text(l.name),
                            path: text(l.path),
                            kind: l.kind,
                            level: l.level.map(text),
                        })
                        .collect(),
                )
            });
        ctx.elf.cache = Some(read);
    }
    ctx.elf.cache.clone().flatten()
}

/// The directories built into the loader, as it names them, the first
/// first: read from the interpreter's own strings, where it has them
/// (each distribution sets its own); else the usual ones.
pub(super) fn built_in(ctx: &mut Ctx<'_>) -> Vec<String> {
    if let Some(dirs) = &ctx.elf.built_in {
        return dirs.clone();
    }
    let rules = rules(ctx);
    let read = interpreter(ctx)
        .and_then(|i| ctx.loaded.get(i)?.as_ref())
        .and_then(|l| strings_of_directories(l.data(), rules));
    let dirs = read.unwrap_or_else(|| usual_dirs(ctx, rules));
    ctx.elf.built_in = Some(dirs.clone());
    dirs
}

/// The library directories in `data`, a loader's: glibc's are strings one
/// after another, each ending with a slash; musl's are one, with colons.
pub(super) fn strings_of_directories(data: &[u8], rules: Rules) -> Option<Vec<String>> {
    let is_dir = |s: &[u8]| {
        s.starts_with(b"/")
            && s.windows(3).any(|w| w == b"lib")
            && s.iter().all(u8::is_ascii_graphic)
    };
    let text = |s: &[u8]| String::from_utf8_lossy(s).into_owned();
    match rules {
        Rules::Glibc => {
            let mut run: Vec<&[u8]> = Vec::new();
            for s in data.split(|&b| b == 0) {
                if s.len() > 4 && s.ends_with(b"/") && is_dir(s) && run.len() < 64 {
                    run.push(s);
                    continue;
                }
                // (`/lib` and `/usr/lib`, or the like: two at least.)
                if run.len() >= 2 {
                    break;
                }
                run.clear();
            }
            (run.len() >= 2).then(|| {
                run.iter()
                    .map(|s| text(s).trim_end_matches('/').to_string())
                    .collect()
            })
        }
        Rules::Musl => data
            .split(|&b| b == 0)
            .find(|s| s.contains(&b':') && s.split(|&b| b == b':').all(is_dir))
            .map(|s| text(s).split(':').map(str::to_string).collect()),
        Rules::Bionic => None,
    }
}

/// The usual default directories: glibc's as Debian and as others build it
/// (multiarch, `lib64` for 64-bit objects, `lib`); musl's; Android's.
pub(super) fn usual_dirs(ctx: &Ctx<'_>, rules: Rules) -> Vec<String> {
    let arch = ctx.search.arch.as_ref();
    let wide = arch.and_then(crate::search::Arch::elf_wide) == Some(true);
    let mut dirs: Vec<String> = Vec::new();
    match rules {
        Rules::Musl => {
            return ["/lib", "/usr/local/lib", "/usr/lib"]
                .map(str::to_string)
                .to_vec();
        }
        Rules::Bionic => {
            let lib = if wide { "lib64" } else { "lib" };
            for d in [
                "/system",
                "/vendor",
                "/odm",
                "/apex/com.android.runtime",
                "/apex/com.android.art",
            ] {
                dirs.push(format!("{d}/{lib}"));
            }
            dirs.push(format!("/apex/com.android.runtime/{lib}/bionic"));
        }
        Rules::Glibc => {
            let big = arch.is_some_and(crate::search::Arch::big_endian);
            let triple = match arch.map(|a| a.name.as_str()) {
                Some("x64" | "x86_64") => Some("x86_64-linux-gnu"),
                Some("x86" | "i386") => Some("i386-linux-gnu"),
                Some("arm64" | "aarch64") => Some("aarch64-linux-gnu"),
                Some("arm" | "thumb") => Some("arm-linux-gnueabihf"),
                Some("riscv64") => Some("riscv64-linux-gnu"),
                Some("loongarch64") => Some("loongarch64-linux-gnu"),
                Some("powerpc64") if big => Some("powerpc64-linux-gnu"),
                Some("powerpc64") => Some("powerpc64le-linux-gnu"),
                Some("powerpc") => Some("powerpc-linux-gnu"),
                Some("mips") if big => Some("mips-linux-gnu"),
                Some("mips") => Some("mipsel-linux-gnu"),
                Some("mips64") if big => Some("mips64-linux-gnuabi64"),
                Some("mips64") => Some("mips64el-linux-gnuabi64"),
                _ => None,
            };
            if let Some(t) = triple {
                dirs.extend([format!("/lib/{t}"), format!("/usr/lib/{t}")]);
            }
            if wide {
                dirs.extend(["/lib64".to_string(), "/usr/lib64".to_string()]);
            }
            dirs.extend(["/lib".to_string(), "/usr/lib".to_string()]);
        }
    }
    dirs
}

/// The processor levels `glibc-hwcaps` directories are for (ld.so's
/// manual page), of each machine that has any, the lowest first.
pub(super) const LEVELS: &[&[&str]] = &[
    &["x86-64-v2", "x86-64-v3", "x86-64-v4"],
    &["power9", "power10"],
    &["z13", "z14", "z15", "z16"],
];

/// The levels the processor asked for has, the highest first.
pub(super) fn levels(ctx: &Ctx<'_>) -> Vec<&'static str> {
    let Some(cpu) = ctx.options.cpu.as_deref() else {
        return Vec::new();
    };
    LEVELS
        .iter()
        .find_map(|names| {
            let at = names.iter().position(|n| *n == cpu)?;
            Some(names[..=at].iter().rev().copied().collect())
        })
        .unwrap_or_default()
}

/// Whether `cpu` names a processor level this knows.
pub(crate) fn is_level(cpu: &str) -> bool {
    LEVELS.iter().any(|names| names.contains(&cpu))
}

/// Every level's name.
pub(crate) fn level_names() -> impl Iterator<Item = &'static str> {
    LEVELS.iter().flat_map(|names| names.iter().copied())
}

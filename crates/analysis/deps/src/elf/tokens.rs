//! `$ORIGIN` and the other names a path may have in it.

use super::*;

/// The directory module `m` is in: the program's, links followed (as the
/// kernel tells a loader), a library's as it was found.
pub(super) fn origin(ctx: &Ctx<'_>, m: usize) -> Option<PathBuf> {
    origin_of(ctx.graph.modules[m].status.path()?, m == 0)
}

/// The directory `path` is in; `linked`: links followed.
pub(super) fn origin_of(path: &Path, linked: bool) -> Option<PathBuf> {
    if linked && std::fs::symlink_metadata(path).is_ok_and(|d| d.is_symlink()) {
        return std::fs::canonicalize(path)
            .ok()?
            .parent()
            .map(Path::to_path_buf);
    }
    path.parent().map(|_| crate::search::directory_of(path))
}

/// Replaces the tokens of `text` (`$NAME`, `${NAME}`) by what `value` says
/// they are; one it doesn't know stays as it is.
pub(super) fn replace_tokens(text: &str, value: impl Fn(&str) -> Option<String>) -> String {
    let mut out = String::new();
    let mut rest = text;
    while let Some(i) = rest.find('$') {
        let (before, token) = rest.split_at(i);
        out.push_str(before);
        let after = &token[1..];
        let (name, end) = match after.strip_prefix('{') {
            Some(b) => match b.find('}') {
                Some(e) => (&b[..e], e + 3),
                None => ("", 1),
            },
            None => {
                let e = after
                    .find(|c: char| !c.is_ascii_alphanumeric() && c != '_')
                    .unwrap_or(after.len());
                (&after[..e], e + 1)
            }
        };
        match value(name) {
            Some(v) => out.push_str(&v),
            None => out.push_str(&token[..end]),
        }
        rest = &token[end..];
    }
    out.push_str(rest);
    out
}

/// What a name or a search path entry of module `m` is, its tokens
/// replaced: a path on this machine (under the system root, but for what
/// starts with `$ORIGIN`). `None`: under a system root there isn't.
pub(super) fn expand(ctx: &mut Ctx<'_>, m: usize, entry: &str) -> Option<PathBuf> {
    let origin = origin(ctx, m);
    expand_from(ctx, origin.as_deref(), entry)
}

/// The same, of an object in the directory `origin`.
pub(super) fn expand_from(
    ctx: &mut Ctx<'_>,
    origin: Option<&Path>,
    entry: &str,
) -> Option<PathBuf> {
    let library = entry
        .contains("LIB")
        .then(|| built_in(ctx).first().cloned())
        .flatten()
        .unwrap_or_default();
    // (An entry that starts with it is where the object is on this
    // machine; elsewhere in one, it is what the system would call that.)
    let starts = ["$ORIGIN", "${ORIGIN}"]
        .iter()
        .filter_map(|t| entry.strip_prefix(t))
        .any(|r| {
            entry.starts_with("${")
                || !r.starts_with(|c: char| c.is_ascii_alphanumeric() || c == '_')
        });
    let here = origin.map(|o| o.to_string_lossy().into_owned());
    let there = origin.map(|o| {
        let inside = ctx.sysroot.as_ref().and_then(|r| o.strip_prefix(r).ok());
        match inside {
            Some(i) => format!("/{}", i.to_string_lossy().replace('\\', "/")),
            None => o.to_string_lossy().into_owned(),
        }
    });
    let platform = ctx
        .search
        .arch
        .as_ref()
        .map_or("", |a| match a.name.as_str() {
            "x64" => "x86_64",
            "arm64" => "aarch64",
            other => other,
        });
    let first = std::cell::Cell::new(starts);
    let text = replace_tokens(entry, |name| match name {
        "ORIGIN" if first.replace(false) => here.clone(),
        "ORIGIN" => there.clone(),
        "LIB" => Some(library.trim_matches('/').to_string()),
        "PLATFORM" => Some(platform.to_string()),
        _ => None,
    });
    if entry.contains("PLATFORM") && !text.contains("PLATFORM") {
        ctx.note(format!(
            "$PLATFORM in {entry} was taken for {platform}: glibc has other names for some \
             processors (haswell)"
        ));
    }
    if starts {
        here.is_some().then(|| PathBuf::from(text))
    } else if text.starts_with('/') {
        rooted(ctx, &text)
    } else {
        // (Relative to the current directory: the program's, here.)
        Some(ctx.root_dir.join(text))
    }
}

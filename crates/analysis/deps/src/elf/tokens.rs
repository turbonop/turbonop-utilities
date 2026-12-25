//! `$ORIGIN` and the other names a path may have in it.

use turbonop_elf::Machine;

use super::*;
use crate::search::Arch;

/// What glibc has for `$PLATFORM`.
struct Platform {
    name: &'static str,
    /// What it may be besides, by the processor; nothing if it is the one.
    others: &'static str,
}

/// The one of the root's machine (docs/loader-questions.md, 15); `None` if
/// Linux says none there, or the machine isn't known.
fn platform(ctx: &Ctx<'_>) -> Option<Platform> {
    let arch = ctx.search.arch.as_ref()?;
    let big = arch.big_endian();
    let (name, others) = match arch.elf_machine()? {
        Machine::X86_64 => ("x86_64", "haswell or xeon_phi (glibc 2.26 on)"),
        Machine::I386 => ("i686", "i586 or older"),
        Machine::AARCH64 if big => ("aarch64_be", ""),
        Machine::AARCH64 => ("aarch64", ""),
        Machine::ARM if big => ("v7b", "v8b, v6b or older"),
        Machine::ARM => ("v7l", "v8l, v6l or older"),
        Machine::LOONGARCH => ("loongarch", ""),
        Machine::PARISC => ("PARISC", ""),
        Machine::ALPHA | Machine::ALPHA_UNOFFICIAL => ("ev67", "ev56 or ev6"),
        Machine::S390 => ("z16", "another's name, z10 to z17"),
        Machine::PPC64 => ("power9", "another's name, as power8 or power10"),
        Machine::PPC => ("powerpc", "a processor's name, as ppc7450"),
        Machine::MIPS => ("mips", "a processor's name, as octeon"),
        Machine::SH if big => ("sh4eb", "another's, as sh2eb or sh4aeb"),
        Machine::SH => ("sh4", "another's, as sh2 or sh4a"),
        _ => return None,
    };
    Some(Platform { name, others })
}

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
    let library = match rules(ctx) {
        _ if !entry.contains("LIB") => String::new(),
        Rules::Bionic => android::library_directory(ctx).into(),
        Rules::Glibc | Rules::Musl => built_in(ctx).first().cloned().unwrap_or_default(),
    };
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
    let processor = platform(ctx);
    let machine = ctx.search.arch.as_ref().and_then(Arch::elf_machine);
    let rules = rules(ctx);
    let first = std::cell::Cell::new(starts);
    let nothing = std::cell::Cell::new(false);
    let named = std::cell::Cell::new(false);
    let text = replace_tokens(entry, |name| match name {
        "ORIGIN" if first.replace(false) => here.clone(),
        "ORIGIN" => there.clone(),
        "LIB" if rules != Rules::Musl => Some(library.trim_matches('/').to_string()),
        // (Android's linker leaves it as it is.)
        "PLATFORM" if rules == Rules::Glibc => {
            named.set(true);
            nothing.set(processor.is_none());
            processor.as_ref().map(|p| p.name.to_string())
        }
        _ => None,
    });
    // (glibc leaves out what has it where the system says no name.)
    if nothing.get() {
        if machine.is_some() {
            ctx.note(format!(
                "{entry} counts for nothing: Linux has no $PLATFORM on this machine"
            ));
        }
        return None;
    }
    if named.get()
        && let Some(p) = processor
        && !p.others.is_empty()
    {
        ctx.note(format!(
            "$PLATFORM in {entry} was taken for {}: it is by the processor, and may be {}",
            p.name, p.others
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

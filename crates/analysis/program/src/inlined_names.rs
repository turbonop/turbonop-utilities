//! Which of the functions of one name a copy of an inlined function is of.
//!
//! With line tables only (`debug = "line-tables-only"`,
//! `-gline-tables-only`), rustc and Clang describe an inlined function in DWARF by the last part of its name: `new`,
//! `{closure#0}`. It has no symbol to say the rest. But the lines of its own
//! code are of the file it is written in: `new (alloc/src/vec/mod.rs)`.

use std::collections::BTreeSet;

use turbonop_debuginfo::{DebugInfo, InlineSite, InlineSites, LineSpan, SourceLines};
use turbonop_hash::Map as HashMap;

/// Names each inlined function of `sites` that has no path (of rustc's units,
/// or with nothing but its name, in `debug`'s DWARF) with its file, by `lines`. Two of a name in one file
/// stay one; so does what has no code of its own to say.
pub(crate) fn with_files(
    sites: &mut InlineSites,
    debug: &DebugInfo<'_>,
    lines: impl FnOnce() -> Option<std::sync::Arc<SourceLines>>,
) {
    if debug.dwarf().is_none() || !debug.has_rust() && !sites.only_named.contains(&true) {
        return;
    }
    let pathless: Vec<bool> = sites.inlinees.iter().map(|n| !has_path(n)).collect();
    if !pathless.contains(&true) {
        return;
    }
    let rust = debug.rust_compilands();
    let named_by_file: Vec<bool> = turbonop_par::map_range(sites.sites.len(), 64 * 1024, |i| {
        let s = &sites.sites[i];
        pathless.get(s.inlinee as usize) == Some(&true)
            && (rust.get(s.compiland as usize) == Some(&true)
                || sites.only_named.get(s.inlinee as usize) == Some(&true))
    });
    if !named_by_file.contains(&true) {
        return;
    }
    let Some(lines) = lines() else { return };
    let files = files_of(sites, &lines.spans, &named_by_file);
    let mut named: HashMap<(u32, u32), u32> = HashMap::default();
    for ((s, file), wanted) in sites.sites.iter_mut().zip(files).zip(named_by_file) {
        if !wanted {
            continue;
        }
        let Some(file) = file else { continue };
        let of = s.inlinee;
        s.inlinee = *named.entry((of, file)).or_insert_with(|| {
            let path = lines.files.get(file as usize).map_or("", String::as_str);
            let name = format!("{} ({})", sites.inlinees[of as usize], short(path));
            sites.inlinees.push(name);
            sites
                .params
                .push(sites.params.get(of as usize).copied().flatten());
            u32::try_from(sites.inlinees.len() - 1).unwrap_or(of)
        });
    }
}

/// Whether `name` has more than its last part (its generic arguments aside).
fn has_path(name: &str) -> bool {
    let end = name.find('<').filter(|&i| i > 0).unwrap_or(name.len());
    name[..end].contains("::")
}

/// The file each site's function is of, of those `wanted`: the one most of
/// the own code (none of a function inlined into it) of all the function's
/// copies in the unit is of. (One copy's alone can be another's: a few
/// instructions, among its caller's.)
fn files_of(sites: &InlineSites, spans: &[LineSpan], wanted: &[bool]) -> Vec<Option<u32>> {
    let all = &sites.sites;
    let mut order: Vec<u32> = (0..u32::try_from(all.len()).unwrap_or(u32::MAX)).collect();
    turbonop_par::sort_by(&mut order, |&a, &b| {
        (all[a as usize].function, a).cmp(&(all[b as usize].function, b))
    });
    let groups: Vec<&[u32]> = order
        .chunk_by(|&a, &b| all[a as usize].function == all[b as usize].function)
        .collect();
    let found = turbonop_par::map_balanced(&groups, 16, |group| {
        let mut bytes: HashMap<(u32, u32), u64> = HashMap::default();
        own_code(sites, group, &mut |site, start, end| {
            let s = &all[site as usize];
            if wanted[site as usize] {
                lines_in(spans, start, end, s, &mut |file, size| {
                    *bytes.entry((s.inlinee, file)).or_default() += size;
                });
            }
        });
        bytes
    });
    let mut bytes: HashMap<(u32, u32), u64> = HashMap::default();
    for (of, size) in found.into_iter().flatten() {
        *bytes.entry(of).or_default() += size;
    }
    let mut best: HashMap<u32, (u64, std::cmp::Reverse<u32>)> = HashMap::default();
    for ((inlinee, file), size) in bytes {
        // (Of as many bytes each, the first.)
        let of = (size, std::cmp::Reverse(file));
        best.entry(inlinee)
            .and_modify(|b| *b = (*b).max(of))
            .or_insert(of);
    }
    let file = |(s, wanted): (&InlineSite, &bool)| {
        let of = best.get(&s.inlinee).filter(|_| *wanted)?;
        Some(of.1.0)
    };
    all.iter().zip(wanted).map(file).collect()
}

/// Each piece of code of the sites `group`, all in one function, that is
/// some's own: that no deeper one has. (Copies of one, which the linker
/// folded together, each have it.)
fn own_code(sites: &InlineSites, group: &[u32], each: &mut dyn FnMut(u32, u64, u64)) {
    // Where each starts and ends (an end before a start there).
    let mut edges: Vec<(u64, bool, u32, u32)> = Vec::new();
    for &i in group {
        let s = &sites.sites[i as usize];
        for &(start, size) in s.ranges.iter().filter(|r| r.1 > 0) {
            edges.push((start, true, s.depth, i));
            edges.push((start.saturating_add(size), false, s.depth, i));
        }
    }
    edges.sort_unstable();
    let mut open: BTreeSet<(u32, u32)> = BTreeSet::new();
    let mut at = 0;
    for (address, starts, depth, site) in edges {
        if address > at
            && let Some(&(deepest, _)) = open.last()
        {
            for &(_, s) in open.range((deepest, 0)..) {
                each(s, at, address);
            }
        }
        at = address;
        match starts {
            true => open.insert((depth, site)),
            false => open.remove(&(depth, site)),
        };
    }
}

/// The files of the lines of the code at `[start, end)`, and how much each
/// has, for the site `of`: those of its unit's own table, but for that of the
/// function it is in at its start. (That is the outer function's, though
/// what is there can be said to be inlined code.)
fn lines_in(
    spans: &[LineSpan],
    start: u64,
    end: u64,
    of: &InlineSite,
    each: &mut dyn FnMut(u32, u64),
) {
    /// How many that start before it are looked through, for one that
    /// reaches it.
    const BEFORE: usize = 8;
    let first = spans.partition_point(|s| s.addr <= start);
    for s in &spans[first.saturating_sub(BEFORE)..] {
        if s.addr >= end {
            break;
        }
        let covered = s
            .addr
            .saturating_add(s.size)
            .min(end)
            .saturating_sub(s.addr.max(start));
        if covered > 0 && s.compiland == of.compiland && s.addr != of.function {
            each(s.file, covered);
        }
    }
}

/// A source file's path without what every one of its library's has: the
/// standard library's from its crate, a package's from the package.
fn short(path: &str) -> String {
    let path = without_parents(&path.replace('\\', "/"));
    let after = |marker: &str| path.find(marker).map(|i| &path[i + marker.len()..]);
    let standard = (path.starts_with("/rustc/"))
        .then(|| after("/library/"))
        .flatten()
        .or_else(|| after("/rustlib/src/rust/library/"));
    if let Some(rest) = standard {
        return rest.to_string();
    }
    // (`registry/src/<index>/semver-1.0.27/src/lib.rs`)
    let registry = after("/registry/src/").or_else(|| after("/registry/"));
    if let Some((_, rest)) = registry.and_then(|r| r.split_once('/')) {
        return rest.to_string();
    }
    path
}

/// `path` with each `directory/..`, and each `.` in it but the first, taken
/// out, as it is written (no link followed).
fn without_parents(path: &str) -> String {
    let mut out: Vec<&str> = Vec::new();
    for part in path.split('/') {
        match (part, out.last()) {
            ("..", Some(&last)) if !matches!(last, "" | "." | "..") && !last.ends_with(':') => {
                out.pop();
            }
            (".", Some(_)) => {}
            _ => out.push(part),
        }
    }
    out.join("/")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn site(inlinee: u32, depth: u32, compiland: u32, ranges: &[(u64, u64)]) -> InlineSite {
        InlineSite {
            inlinee,
            function: 0x100,
            ranges: ranges.to_vec(),
            compiland,
            depth,
        }
    }

    #[test]
    fn a_copy_is_of_the_file_of_its_own_code() {
        let span = |addr, size, file, compiland| LineSpan {
            addr,
            size,
            file,
            line: 1,
            compiland,
        };
        // 0: most of its own code is file 1's, though what is inlined into it
        // (1, file 2's) is larger. 2: the same in a unit folded with it.
        // 3: all of its code is another's, but it is the function 0 is.
        let sites = InlineSites {
            inlinees: vec!["new".into(); 3],
            params: vec![None; 3],
            unplaced: None,
            only_named: Vec::new(),
            sites: vec![
                site(0, 0, 0, &[(0x100, 0x30), (0x200, 4)]),
                site(1, 1, 0, &[(0x104, 0x20)]),
                site(2, 1, 5, &[(0x104, 0x20)]),
                site(0, 0, 0, &[(0x300, 8)]),
                site(1, 1, 0, &[(0x300, 8)]),
            ],
        };
        let spans = [
            span(0x100, 4, 3, 0),
            span(0x104, 0x20, 2, 0),
            span(0x104, 0x20, 4, 5),
            span(0x124, 0xc, 1, 0),
            span(0x200, 4, 1, 0),
            span(0x300, 8, 2, 0),
        ];
        let files = files_of(&sites, &spans, &[true; 5]);
        assert_eq!(files, [Some(1), Some(2), Some(4), Some(1), Some(2)]);
        let some = files_of(&sites, &spans, &[false, true, false, false, false]);
        assert_eq!(some, [None, Some(2), None, None, None]);
        // The line at the function's start isn't of what is inlined there.
        let sites = InlineSites {
            inlinees: vec!["eq".into()],
            params: vec![None],
            unplaced: None,
            only_named: Vec::new(),
            sites: vec![site(0, 0, 0, &[(0x100, 4)])],
        };
        assert_eq!(files_of(&sites, &spans, &[true]), [None]);
    }

    #[test]
    fn short_paths() {
        for (path, is) in [
            (
                "/rustc/0ef1/library/alloc/src/vec/mod.rs",
                "alloc/src/vec/mod.rs",
            ),
            (
                r"C:\x\lib/rustlib/src/rust\library/core/src/hint.rs",
                "core/src/hint.rs",
            ),
            (
                "/x/.cargo/registry/src/index.crates.io-1949/semver-1.0.27/src/lib.rs",
                "semver-1.0.27/src/lib.rs",
            ),
            (
                "/cargo/registry/25cd/gimli-0.34.0/src/a.rs",
                "gimli-0.34.0/src/a.rs",
            ),
            ("/w/library/src/a.rs", "/w/library/src/a.rs"),
            ("/w/build/a/../../src/a.h", "/w/src/a.h"),
            ("../../src/a.h", "../../src/a.h"),
            ("/../a.h", "/../a.h"),
            (r"C:\..\w\b\..\a.h", "C:/../w/a.h"),
        ] {
            assert_eq!(short(path), is);
        }
    }
}

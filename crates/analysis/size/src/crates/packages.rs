//! Packages and crates, as paths, mangled names, and codegen units' names
//! say them.

use super::*;

/// What a path says of the package a source file is in.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub(super) struct Package {
    /// `None`: a registry's, but whose isn't said (the standard library's
    /// own dependencies are so named, in recent releases).
    pub(super) origin: Option<Origin>,
    /// The package's name, if the path has it.
    pub(super) name: Option<String>,
    pub(super) version: Option<String>,
    /// The directory all its files are in.
    pub(super) root: String,
}

/// `name-1.2.3` as its parts.
pub(super) fn name_and_version(directory: &str) -> Option<(&str, &str)> {
    let mut at = 0;
    loop {
        let dash = at + directory.get(at..)?.find('-')?;
        let (name, version) = (&directory[..dash], &directory[dash + 1..]);
        let mut numbers = version.splitn(3, '.');
        let whole = |n: Option<&str>| {
            n.is_some_and(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()))
        };
        if whole(numbers.next())
            && whole(numbers.next())
            && numbers
                .next()
                .is_some_and(|n| n.starts_with(|c: char| c.is_ascii_digit()))
            && !name.is_empty()
        {
            return Some((name, version));
        }
        at = dash + 1;
    }
}

/// The package the file at `path` (absolute) is in: a file's own directory,
/// for one in none that is known.
pub(super) fn package(path: &str) -> Package {
    let path = path.replace('\\', "/");
    // What follows the first `marker`, and where that is.
    let after = |marker: &str| {
        let at = path.find(marker)? + marker.len();
        Some((at, &path[at..]))
    };
    // The package whose directory's name begins at `at`.
    let named = |at: usize, origin: Option<Origin>| {
        let end = at + path[at..].find('/')?;
        let (name, version) = name_and_version(&path[at..end])?;
        Some(Package {
            origin,
            name: Some(name.to_string()),
            version: Some(version.to_string()),
            root: path[..=end].to_string(),
        })
    };
    let std = path
        .starts_with("/rustc/")
        .then(|| after("/library/"))
        .flatten()
        .or_else(|| after("/rustlib/src/rust/library/"));
    if let Some((at, rest)) = std {
        if let Some(vendored) = rest.find("vendor/")
            && let Some(p) = named(at + vendored + "vendor/".len(), Some(Origin::Std))
        {
            return p;
        }
        return Package {
            origin: Some(Origin::Std),
            name: None,
            version: None,
            root: path[..at].to_string(),
        };
    }
    if let Some((at, _)) = after("/rust/deps/")
        && let Some(p) = named(at, Some(Origin::Std))
    {
        return p;
    }
    if let Some((at, rest)) = after("/registry/") {
        let (at, rest, origin) = match rest.strip_prefix("src/") {
            Some(rest) => (at + 4, rest, Some(Origin::Dependency)),
            None => (at, rest, None),
        };
        if let Some(index) = rest.find('/')
            && let Some(p) = named(at + index + 1, origin)
        {
            return p;
        }
    }
    if let Some((at, rest)) = after("/git/checkouts/") {
        let mut parts = rest.splitn(3, '/');
        if let (Some(repository), Some(commit), Some(_)) =
            (parts.next(), parts.next(), parts.next())
        {
            return Package {
                origin: Some(Origin::Dependency),
                name: None,
                version: Some(format!("git {commit}")),
                root: path[..at + repository.len() + commit.len() + 2].to_string(),
            };
        }
    }
    let directory = path.rfind('/').map_or(0, |i| i + 1);
    Package {
        origin: Some(Origin::Own),
        name: None,
        version: None,
        root: path[..directory].to_string(),
    }
}

impl Package {
    /// Whether the crate `name` is the package's, by its name.
    pub(super) fn is_of(&self, name: &str) -> bool {
        let same = |a: &str, b: &str| {
            let letters =
                |s: &str| -> Vec<u8> { s.bytes().filter(|b| !matches!(b, b'-' | b'_')).collect() };
            letters(a) == letters(b)
        };
        self.name.as_deref().is_some_and(|n| same(n, name))
    }
}

/// The crates a v0 mangled name names, in order: each one's name and stable
/// ID. (Its tokens are read, not its grammar: a name that isn't one gives
/// what looks like some.)
pub(super) fn crates_named(name: &str) -> Vec<(&str, u64)> {
    let bytes = name.as_bytes();
    let mut out = Vec::new();
    // Digits in base 62 and the `_` after them: the number, and what
    // follows.
    let base62 = |mut at: usize| -> Option<(u64, usize)> {
        let start = at;
        let mut n = 0u64;
        loop {
            let digit = match *bytes.get(at)? {
                b'_' => break,
                b @ b'0'..=b'9' => b - b'0',
                b @ b'a'..=b'z' => b - b'a' + 10,
                b @ b'A'..=b'Z' => b - b'A' + 36,
                _ => return None,
            };
            n = n.wrapping_mul(62).wrapping_add(u64::from(digit));
            at += 1;
        }
        let n = if at == start { 0 } else { n.wrapping_add(1) };
        Some((n, at + 1))
    };
    // An identifier: its text, and what follows.
    let identifier = |mut at: usize| -> Option<(&str, usize)> {
        let start = at;
        while bytes.get(at).is_some_and(u8::is_ascii_digit) {
            at += 1;
        }
        let len: usize = name.get(start..at)?.parse().ok()?;
        at += usize::from(bytes.get(at) == Some(&b'_'));
        let end = at.checked_add(len)?;
        Some((name.get(at..end)?, end))
    };
    let mut at = if name.starts_with("_R") {
        2
    } else {
        return out;
    };
    while let Some(&b) = bytes.get(at) {
        at += 1;
        match b {
            b'C' => {
                let (id, next) = match bytes.get(at) {
                    Some(b's') => match base62(at + 1) {
                        // (An absent one is 0; `s_` is 1.)
                        Some((n, next)) => (n.wrapping_add(1), next),
                        None => continue,
                    },
                    _ => (0, at),
                };
                if let Some((text, next)) = identifier(next) {
                    out.push((text, id));
                    at = next;
                }
            }
            b'0'..=b'9' => match identifier(at - 1) {
                Some((_, next)) => at = next,
                None => break,
            },
            b's' | b'B' | b'L' | b'G' => {
                if let Some((_, next)) = base62(at) {
                    at = next;
                }
            }
            // A constant: its type, and its value in hexadecimal.
            b'K' if bytes.get(at).is_some_and(u8::is_ascii_lowercase) => {
                let value = bytes[at..].iter().position(|&b| b == b'_');
                at += if bytes[at] == b'p' {
                    1
                } else {
                    value.map_or(1, |v| v + 1)
                };
            }
            b'.' => break,
            _ => {}
        }
    }
    out
}

/// Whose the symbol mangled as `raw` is: its crate's name, and stable ID (of
/// a v0 name). `None` for a name that isn't Rust's, or is in no crate.
pub(super) fn owner_of_mangled(raw: &str) -> Option<(String, Option<u64>)> {
    if !turbonop_demangle::rust::is_rust(raw) {
        return None;
    }
    // (Mach-O's names have one more underscore.)
    let v0 = raw.strip_prefix('_').filter(|r| r.starts_with("_R"));
    let v0 = v0.or_else(|| raw.starts_with("_R").then_some(raw));
    let named = v0.map(crates_named).unwrap_or_default();
    // What the path begins with: a crate, an impl (whose own path comes
    // first), or `<T as Trait>`, a trait's own method: the trait's crate's.
    let begins = v0.and_then(|r| r.bytes().skip(2).find(|b| b"CMXY".contains(b)));
    if let (Some(b'C' | b'M' | b'X'), Some(&(name, id))) = (begins, named.first()) {
        return Some((name.to_string(), Some(id)));
    }
    let mut text = String::new();
    if !turbonop_demangle::rust::demangle_into(raw, &mut text) {
        return None;
    }
    let owner = if begins == Some(b'Y') {
        trait_crate(&text).or_else(|| crate_of(&text))
    } else {
        crate_of(&text)
    };
    let owner = owner.filter(|o| !o.starts_with('['))?;
    let mut ids: Vec<u64> = named
        .iter()
        .filter(|(n, _)| *n == owner)
        .map(|n| n.1)
        .collect();
    ids.sort_unstable();
    ids.dedup();
    let id = match ids[..] {
        [one] => Some(one),
        _ => None,
    };
    Some((owner, id))
}

/// The crate of the trait in `<T as Trait>::method`.
pub(super) fn trait_crate(name: &str) -> Option<String> {
    let path = crate::sources::qualified_trait(name)?;
    let head = &path[..path.find("::")?];
    (!head.is_empty() && !head.contains(['<', ' ', '&'])).then(|| head.to_string())
}

/// The package of a source file no unit's crate is near (link-time
/// optimization leaves one unit): its `src` directory's.
pub(super) fn source_root(mut p: Package) -> Option<Package> {
    let absolute = p.root.starts_with('/') || p.root.as_bytes().get(1) == Some(&b':');
    let src = p.root.find("/src/")?;
    p.root.truncate(src + "/src/".len());
    absolute.then_some(p)
}

/// `path`, from `directory` if it is relative.
pub(super) fn joined(directory: &str, path: &str) -> String {
    let absolute = path.starts_with(['/', '\\']) || path.as_bytes().get(1) == Some(&b':');
    if absolute || directory.is_empty() {
        path.to_string()
    } else {
        format!("{}/{path}", directory.trim_end_matches('/'))
    }
}

/// A codegen unit's source as rustc names it, `src/lib.rs/@/<unit>`: its
/// parts.
pub(super) fn split_unit(source: &str) -> Option<(&str, &str)> {
    source
        .rsplit_once("/@/")
        .or_else(|| source.rsplit_once("\\@\\"))
}

/// The crate a codegen unit's name has, and its stable ID
/// (`semver.d8e88031eb797ede-cgu.0`).
pub(super) fn unit_crate(unit: &str) -> Option<(&str, u64)> {
    let (name, rest) = unit.split_once('.')?;
    let (id, _) = rest.split_once("-cgu.").or_else(|| rest.split_once('-'))?;
    let id = u64::from_str_radix(id, 16).ok()?;
    (!name.is_empty()).then_some((name, id))
}

/// The crate an object's name has, and its stable ID: what
/// `semver-53cc5f8c232e6c3d.semver.d8e88031eb797ede-cgu.0` ends with.
pub(super) fn object_crate(object: &str) -> Option<(&str, u64)> {
    let (before, _) = object.rsplit_once("-cgu.")?;
    let name = before.rsplit_once('.')?.0;
    let start = name.rfind('.').map_or(0, |i| i + 1);
    unit_crate(object.get(start..)?)
}

/// The packages the paths in `data` are in, each once.
pub(super) fn packages_mentioned(data: &[u8]) -> Vec<Package> {
    let Ok(pattern) = regex::bytes::Regex::new(
        r"(?-u)[/\\](?:registry[/\\](?:src[/\\])?[\w.-]{1,99}|rust[/\\]deps)[/\\][\w.+-]{1,199}[/\\]",
    ) else {
        return Vec::new();
    };
    let mut seen: HashSet<Vec<u8>> = HashSet::default();
    let mut out = Vec::new();
    for m in pattern.find_iter(data) {
        if !seen.insert(m.as_bytes().to_vec()) {
            continue;
        }
        let p = package(&String::from_utf8_lossy(m.as_bytes()));
        if p.name.is_some() && !out.contains(&p) {
            out.push(p);
        }
    }
    out
}

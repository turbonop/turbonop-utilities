//! A Rust program's crates: each one's version and where it came from (the
//! standard library, a registry or repository, the program's own sources),
//! and the crate each symbol is of.
//!
//! What is said is what the program records:
//!
//! - A codegen unit's debug information (DWARF or a PDB) names its crate's
//!   root source file, whose path has the package and its version
//!   (`.cargo/registry/src/<index>/semver-1.0.27/src/lib.rs`; `/rustc/<commit>/library/...`,
//!   the standard library's), and (but for an incremental build's) the
//!   crate, with its stable ID (`semver.d8e88031eb797ede-cgu.0`).
//! - A v0 mangled name has the stable ID of each crate it names: symbols of
//!   two versions of a crate are told apart by it.
//! - A crate of generics alone may have no unit linked: the line tables of
//!   its code, compiled into others' units, name its files.
//! - Without debug information, the paths panics report say which packages
//!   there are.
//!
//! What none of them says is not guessed: a crate's origin is then
//! [`Origin::Unknown`], and a symbol that may be of either version of a
//! crate is [`Owner::OneOf`] them.

use turbonop_debuginfo::{Compiland, CompileOptions, DebugInfo, SourceLines, SymbolKind};
use turbonop_hash::{Map as HashMap, Set as HashSet};
use turbonop_image::{AnyImage, ImageView};

use crate::sources::{Source, crate_of};

/// Where a crate came from.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[non_exhaustive]
pub enum Origin {
    /// The standard library, or a crate it is built with.
    Std,
    /// A registry (crates.io), or a Git repository.
    Dependency,
    /// Other sources: the program's own (a copy of another's among them,
    /// as `cargo vendor` makes, too).
    Own,
    /// The program doesn't say.
    Unknown,
}

impl Origin {
    /// As the `crateorigins` source labels it.
    pub fn label(self) -> &'static str {
        match self {
            Origin::Std => "std",
            Origin::Dependency => "dependencies",
            Origin::Own => "own",
            Origin::Unknown => "[origin unknown]",
        }
    }
}

/// A crate of a program.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Crate {
    /// Its name.
    pub name: String,
    /// Its version, or the Git commit it is of (`git 1a2b3c4`), if its
    /// sources' path says.
    pub version: Option<String>,
    /// Where it came from.
    pub origin: Origin,
    /// Its stable ID, which v0 mangled names have, if known.
    pub id: Option<u64>,
}

impl Crate {
    /// Its name, and its version if known.
    pub fn label(&self) -> String {
        match &self.version {
            Some(v) => format!("{} {v}", self.name),
            None => self.name.clone(),
        }
    }
}

/// Whose a symbol is. (Of crates of one name whose versions aren't known,
/// their IDs tell which is which.)
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Owner<'a> {
    /// This crate's.
    Crate(&'a Crate),
    /// One of these crates' (versions of one).
    OneOf(Vec<&'a Crate>),
    /// Of a crate of this name, of which nothing else is known.
    Named(String),
    /// Not Rust: the C++ namespace it is in, `[global]` if in none.
    Namespace(String),
}

impl Owner<'_> {
    /// Its crate's name, with its version (each it may have).
    pub fn label(&self) -> String {
        match self {
            Owner::Crate(c) => c.label(),
            Owner::OneOf(all) => {
                let name = all.first().map_or("", |c| &c.name);
                let mut versions: Vec<&str> = all
                    .iter()
                    .map(|c| c.version.as_deref().unwrap_or("version unknown"))
                    .collect();
                versions.sort_unstable();
                versions.dedup();
                match versions[..] {
                    ["version unknown"] => name.to_string(),
                    [one] => format!("{name} {one}"),
                    _ => format!("{name} ({})", versions.join(" or ")),
                }
            }
            Owner::Named(n) => n.clone(),
            Owner::Namespace(n) if n.starts_with(['[', '(']) => n.clone(),
            Owner::Namespace(n) => format!("{n} (C++)"),
        }
    }

    /// Its crate's origin; `None` if it isn't Rust.
    pub fn origin(&self) -> Option<Origin> {
        Some(match self {
            Owner::Crate(c) => c.origin,
            Owner::OneOf(all) => {
                let first = all.first()?.origin;
                if all.iter().all(|c| c.origin == first) {
                    first
                } else {
                    Origin::Unknown
                }
            }
            Owner::Named(n) if STD_NAMES.contains(&n.as_str()) => Origin::Std,
            Owner::Named(_) => Origin::Unknown,
            Owner::Namespace(_) => return None,
        })
    }
}

/// The label of what is in no crate, by origin.
pub const NO_CRATE: &str = "[no crate]";

/// Names only the standard library's crates have (and `__rustc`, which the
/// compiler gives what it makes itself).
const STD_NAMES: &[&str] = &[
    "core",
    "alloc",
    "std",
    "compiler_builtins",
    "panic_abort",
    "panic_unwind",
    "proc_macro",
    "std_detect",
    "__rustc",
];

/// What a path says of the package a source file is in.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
struct Package {
    /// `None`: a registry's, but whose isn't said (the standard library's
    /// own dependencies are so named, in recent releases).
    origin: Option<Origin>,
    /// The package's name, if the path has it.
    name: Option<String>,
    version: Option<String>,
    /// The directory all its files are in.
    root: String,
}

/// `name-1.2.3` as its parts.
fn name_and_version(directory: &str) -> Option<(&str, &str)> {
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
fn package(path: &str) -> Package {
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
    fn is_of(&self, name: &str) -> bool {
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
fn crates_named(name: &str) -> Vec<(&str, u64)> {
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
fn owner_of_mangled(raw: &str) -> Option<(String, Option<u64>)> {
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
fn trait_crate(name: &str) -> Option<String> {
    let path = crate::sources::qualified_trait(name)?;
    let head = &path[..path.find("::")?];
    (!head.is_empty() && !head.contains(['<', ' ', '&'])).then(|| head.to_string())
}

/// A unit of a program: whether it is another language's, and its crate, if
/// known.
#[derive(Clone, Copy, Debug, Default)]
struct Unit {
    foreign: bool,
    of: Option<u32>,
}

/// What a unit's debug information says of it.
struct Described<'a> {
    foreign: bool,
    /// Its crate's name, and stable ID.
    of: Option<(&'a str, Option<u64>)>,
    /// Where its crate's root is.
    package: Option<Package>,
    /// Whether its library came with the compiler.
    of_std: bool,
}

impl<'a> Described<'a> {
    fn of(options: &'a CompileOptions, compiland: Option<&'a Compiland>) -> Self {
        // (An object of rustc's, which a PDB names: the standard library's
        // dependencies there say nothing else of themselves.)
        let object = compiland
            .and_then(|c| c.name.rsplit(['/', '\\']).next())
            .and_then(|n| n.strip_suffix(".rcgu.o"));
        if options.language != "Rust" && object.is_none() {
            return Self {
                foreign: !options.language.is_empty(),
                of: None,
                package: None,
                of_std: false,
            };
        }
        let source = split_unit(&options.source);
        // (An incremental build's unit doesn't name its crate; its object
        // still does: `semver-53cc5f8c232e6c3d.semver.d8e88031eb797ede-cgu.0`,
        // `shop.eigni9qic5b73yfr5l708hdtm.0luj5de`.)
        let of = source
            .and_then(|(_, unit)| unit_crate(unit))
            .or_else(|| object.and_then(object_crate))
            .map(|(name, id)| (name, Some(id)))
            .or_else(|| {
                let name = object?.split(['-', '.']).next()?;
                (!name.is_empty()).then_some((name, None))
            });
        let directory = options.directory.replace('\\', "/");
        Self {
            foreign: false,
            of,
            package: source.map(|(path, _)| package(&joined(&directory, path))),
            of_std: compiland.is_some_and(|c| c.library.replace('\\', "/").contains("/rustlib/")),
        }
    }
}

/// The crate a unit of a program is of.
pub(crate) struct UnitCrate {
    pub(crate) name: String,
    /// Its version, or commit, if its sources' path says.
    pub(crate) version: Option<String>,
    /// Its stable ID, if known.
    pub(crate) id: Option<u64>,
    /// Whether the unit names it: its sources' directory does, otherwise.
    pub(crate) named: bool,
}

/// The crate of each unit, by what its own debug information (`options`, in
/// order) says: that it is Rust's, and names its crate (or its root is where
/// another's is, which does); or that its sources, another language's among
/// them, are in a package's directory. `None` where it says neither.
pub(crate) fn units(options: &[CompileOptions]) -> Vec<Option<UnitCrate>> {
    let described: Vec<Described<'_>> = options.iter().map(|o| Described::of(o, None)).collect();
    let mut by_root: HashMap<&Package, Option<(&str, Option<u64>)>> = HashMap::default();
    for d in &described {
        if let (Some(of), Some(root)) = (d.of, &d.package) {
            by_root
                .entry(root)
                .and_modify(|one| *one = one.filter(|o| *o == of))
                .or_insert(Some(of));
        }
    }
    let of = |(d, o): (&Described<'_>, &CompileOptions)| {
        let named = d.of.or_else(|| *by_root.get(d.package.as_ref()?)?);
        if let Some((name, id)) = named {
            return Some(UnitCrate {
                name: name.to_string(),
                version: d.package.as_ref().and_then(|p| p.version.clone()),
                id,
                named: true,
            });
        }
        if o.source.is_empty() {
            return None;
        }
        let p = match &d.package {
            Some(p) => p.clone(),
            None => package(&joined(&o.directory.replace('\\', "/"), &o.source)),
        };
        Some(UnitCrate {
            name: p.name?.replace('-', "_"),
            version: p.version,
            id: None,
            named: false,
        })
    };
    described.iter().zip(options).map(of).collect()
}

/// Which registry packages whose paths don't say whose they are
/// (`/cargo/registry/<index>/gimli-0.34.0`, as Rust's own releases have
/// them, and as Cargo's `trim-paths` makes any) are the standard library's.
struct StdPackages {
    all: bool,
    roots: HashSet<String>,
}

impl StdPackages {
    fn has(&self, p: &Package) -> bool {
        self.all || self.roots.contains(&p.root)
    }
}

/// Those of a program of `units`: all, if its own dependencies' paths are
/// whole; else those the standard library's units have code of, or theirs.
fn std_packages(units: &[Described<'_>], lines: &SourceLines, files: &[Package]) -> StdPackages {
    let whole = |p: &Package| p.origin == Some(Origin::Dependency) && p.name.is_some();
    let mut out = StdPackages {
        all: files.iter().any(whole) || units.iter().filter_map(|u| u.package.as_ref()).any(whole),
        roots: HashSet::default(),
    };
    if out.all || files.iter().all(|p| p.origin.is_some()) {
        return out;
    }
    // Which files' packages each unit has code of.
    let mut has: HashSet<(u32, u32)> = HashSet::default();
    for s in &lines.spans {
        if files
            .get(s.file as usize)
            .is_some_and(|p| p.origin.is_none())
        {
            has.insert((s.compiland, s.file));
        }
    }
    let mut grew = true;
    while grew {
        grew = false;
        for &(unit, file) in &has {
            let of_std = units.get(unit as usize).is_some_and(|u| {
                u.of_std
                    || u.package.as_ref().is_some_and(|p| {
                        p.origin == Some(Origin::Std)
                            || p.origin.is_none() && out.roots.contains(&p.root)
                    })
            });
            if of_std && out.roots.insert(files[file as usize].root.clone()) {
                grew = true;
            }
        }
    }
    out
}

/// A program's crates, and whose its symbols are.
#[derive(Clone, Debug, Default)]
pub struct Crates {
    /// Whether there is any Rust in it.
    rust: bool,
    /// Whether link-time optimization merged its crates' units into one, as
    /// far as its debug information says.
    merged: bool,
    all: Vec<Crate>,
    /// Each one's package (an index into `packages`), if known.
    packages_of: Vec<Option<u32>>,
    by_name: HashMap<String, Vec<u32>>,
    by_id: HashMap<u64, u32>,
    packages: Vec<Package>,
    units: Vec<Unit>,
    /// What each unit contributed: (start, end, unit), by address.
    pieces: Vec<(u64, u64, u32)>,
    /// Code by the package its source file is in, by address, where that
    /// isn't the standard library: (start, end, package).
    lines: Vec<(u64, u64, u32)>,
    /// The stable IDs of the crates of the symbols at each address.
    ids: Vec<(u64, u64)>,
}

/// A symbol of a Rust crate, for finding what is known of the crate.
struct Named {
    address: u64,
    name: String,
    id: Option<u64>,
}

/// Whether there is any Rust in a program, as told at once: by the first
/// name mangled as Rust's among `image`'s symbols, or by its debug
/// information's units ([`DebugInfo::has_rust`]). What [`Crates::is_rust`]
/// says, without reading the crates (nor every object of a large PDB: Rust
/// whose objects have been renamed can be missed there).
pub fn has_rust(image: &AnyImage<'_>, debug: Option<&DebugInfo<'_>>) -> bool {
    debug.is_some_and(DebugInfo::has_rust)
        || image
            .symbols()
            .iter()
            .any(|s| std::str::from_utf8(s.name).is_ok_and(turbonop_demangle::rust::is_rust))
}

impl Crates {
    /// The crates of `image`, as it and its debug information say.
    pub fn read(image: &AnyImage<'_>, debug: Option<&DebugInfo<'_>>) -> Crates {
        let mut out = Crates::default();
        let options = debug
            .and_then(|d| d.compile_options().ok())
            .unwrap_or_default();
        let compilands = debug.and_then(|d| d.compilands().ok()).unwrap_or_default();
        let mut symbols = rust_symbols(image, debug);
        out.rust = !symbols.is_empty() || options.iter().any(|o| o.language == "Rust");
        if !out.rust {
            return out;
        }
        if let Some(debug) = debug.filter(|d| d.pdb().is_some()) {
            // (Link-time optimization leaves few publics: its functions, by
            // their crates' names.)
            let named: HashSet<u64> = symbols.iter().map(|s| s.address).collect();
            let rust = |c: Option<u32>| {
                c.and_then(|c| options.get(c as usize))
                    .is_some_and(|o| o.language == "Rust")
            };
            for s in debug.symbols().unwrap_or_default() {
                if s.kind == SymbolKind::Function
                    && rust(s.compiland)
                    && !named.contains(&s.addr)
                    && let Some(name) = crate_of(&s.name).filter(|n| !n.starts_with(['[', '(']))
                {
                    symbols.push(Named {
                        address: s.addr,
                        name,
                        id: None,
                    });
                }
            }
        }
        let described: Vec<Described<'_>> = options
            .iter()
            .enumerate()
            .map(|(i, o)| Described::of(o, compilands.get(i)))
            .collect();
        let lines = debug
            .and_then(|d| d.source_lines().ok())
            .unwrap_or_default();
        let files: Vec<Package> = lines.files.iter().map(|f| package(f)).collect();
        let std = std_packages(&described, &lines, &files);
        let settle = |mut p: Package| {
            if p.origin.is_none() && std.has(&p) {
                p.origin = Some(Origin::Std);
            }
            p
        };
        // The units: each one's crate, and its root.
        let mut packages: HashMap<Package, u32> = HashMap::default();
        let mut roots: Vec<Option<u32>> = Vec::with_capacity(options.len());
        for d in &described {
            let root = d.package.clone();
            let root = root.map(|p| out.package(settle(p), &mut packages));
            roots.push(root);
            let of = d.of.map(|(name, id)| {
                let c = out.add(name, id, root);
                if d.of_std {
                    out.all[c as usize].origin = Origin::Std;
                }
                c
            });
            out.units.push(Unit {
                foreign: d.foreign,
                of,
            });
        }
        if let Some(debug) = debug {
            out.pieces = debug
                .contributions()
                .unwrap_or_default()
                .iter()
                .filter(|c| c.size > 0)
                .map(|c| (c.addr, c.addr.saturating_add(c.size), c.compiland))
                .collect();
            out.pieces.sort_unstable();
        }
        let own: Vec<u32> = (0..out.packages.len() as u32)
            .filter(|&p| out.packages[p as usize].origin == Some(Origin::Own))
            .collect();
        let of_file: Vec<Option<u32>> = files
            .into_iter()
            .map(|p| {
                let p = settle(p);
                match p.origin {
                    Some(Origin::Std) if p.version.is_none() => None,
                    // (Its crate's root's directory, the nearest.)
                    Some(Origin::Own) => own
                        .iter()
                        .copied()
                        .filter(|&o| p.root.starts_with(&out.packages[o as usize].root))
                        .max_by_key(|&o| out.packages[o as usize].root.len())
                        .or_else(|| Some(out.package(source_root(p)?, &mut packages))),
                    _ => Some(out.package(p, &mut packages)),
                }
            })
            .collect();
        for s in &lines.spans {
            let Some(&Some(p)) = of_file.get(s.file as usize) else {
                continue;
            };
            let end = s.addr.saturating_add(s.size);
            match out.lines.last_mut() {
                Some(last) if last.1 == s.addr && last.2 == p => last.1 = end,
                _ => out.lines.push((s.addr, end, p)),
            }
        }
        // (Link-time optimization makes one object of all the crates': in a
        // PDB, one unit, which then says nothing of whose its contents are.)
        let has = |name: &str| symbols.iter().any(|s| s.name == name);
        let unit_of = |name: &str| described.iter().any(|d| d.of.is_some_and(|o| o.0 == name));
        if debug.is_some_and(|d| d.pdb().is_some()) && has("std") && !unit_of("std") {
            for (unit, d) in out.units.iter_mut().zip(&described) {
                if !d.of_std {
                    unit.of = None;
                }
            }
            out.merged = true;
        }
        out.learn(&symbols, image.data(), &mut packages, &settle);
        // A unit that didn't name its crate: the one whose root is there.
        let units = out.units.iter_mut().zip(&roots);
        for (unit, root) in units.filter(|_| !out.merged) {
            if unit.of.is_none() && root.is_some() {
                let mut there = (0..out.all.len()).filter(|&c| out.packages_of[c] == *root);
                if let (Some(one), None) = (there.next(), there.next()) {
                    unit.of = Some(one as u32);
                }
            }
        }
        out.ids = symbols
            .iter()
            .filter_map(|s| Some((s.address, s.id?)))
            .collect();
        out.ids.sort_unstable();
        out.ids.dedup();
        out
    }

    /// Finds what is known of the crates `symbols` name and no unit does.
    fn learn(
        &mut self,
        symbols: &[Named],
        data: &[u8],
        packages: &mut HashMap<Package, u32>,
        settle: &impl Fn(Package) -> Package,
    ) {
        // Each crate, and the packages its functions begin in.
        type Key<'a> = (&'a str, Option<u64>);
        let mut order: Vec<Key<'_>> = Vec::new();
        let mut votes: HashMap<Key<'_>, Vec<u32>> = HashMap::default();
        for s in symbols {
            // (A unit may name its crate, and not where it is from.)
            let placed = |&c: &u32| {
                self.packages_of[c as usize].is_some()
                    || self.all[c as usize].origin != Origin::Unknown
            };
            let known = match s.id {
                Some(id) => self.by_id.get(&id).is_some_and(placed),
                None => self
                    .by_name
                    .get(&s.name)
                    .is_some_and(|all| all.iter().any(placed)),
            };
            if known {
                continue;
            }
            let key = (s.name.as_str(), s.id);
            let found = self.package_at(s.address).filter(|&p| {
                let p = &self.packages[p as usize];
                p.is_of(&s.name) || p.origin == Some(Origin::Own)
            });
            let list = votes.entry(key).or_insert_with(|| {
                order.push(key);
                Vec::new()
            });
            if let Some(p) = found
                && !list.contains(&p)
            {
                list.push(p);
            }
        }
        // The packages the image's own strings name (where panics are).
        let mut mentioned: Option<Vec<Package>> = None;
        for key in &order {
            let (name, id) = *key;
            if STD_NAMES.contains(&name) {
                self.add(name, id, None);
                continue;
            }
            let found = &votes[key];
            // (An inlined function of the program's own can begin another
            // crate's: the package of its name is meant, if there is one.)
            let of_name: Vec<u32> = found
                .iter()
                .copied()
                .filter(|&p| self.packages[p as usize].is_of(name))
                .collect();
            let found = if of_name.is_empty() { found } else { &of_name };
            // (A unit that names its crate without its ID, an incremental
            // build's: the crate there, or the only one of the name. A
            // library's and a program's of one name and place are one.)
            let without: Vec<u32> = self.by_name.get(name).map_or_else(Vec::new, |all| {
                let without = all.iter().filter(|&&c| self.all[c as usize].id.is_none());
                without.copied().collect()
            });
            if let Some(id) = id {
                let there = without
                    .iter()
                    .find(|&&c| self.packages_of[c as usize].is_some_and(|p| found.contains(&p)));
                let only = match without[..] {
                    [one] if found.is_empty() && self.by_name[name].len() == 1 => Some(one),
                    _ => None,
                };
                if let Some(c) = there.copied().or(only) {
                    self.by_id.insert(id, c);
                    continue;
                }
            }
            match (&found[..], id) {
                (&[one], _) => {
                    self.add(name, id, Some(one));
                    continue;
                }
                ([_, ..], None) => {
                    for &p in found {
                        self.add(name, None, Some(p));
                    }
                    continue;
                }
                ([_, _, ..], Some(_)) | ([], _) => {}
            }
            let mentioned = mentioned
                .get_or_insert_with(|| packages_mentioned(data).into_iter().map(settle).collect());
            let of_name: Vec<&Package> = mentioned.iter().filter(|p| p.is_of(name)).collect();
            let i = self.add(name, id, None);
            let mut ids: Vec<Option<u64>> = order
                .iter()
                .filter(|k| k.0 == name)
                .map(|k| k.1)
                .chain(self.by_name[name].iter().map(|&c| self.all[c as usize].id))
                .collect();
            ids.sort_unstable();
            ids.dedup();
            let Some(first) = of_name.first() else {
                continue;
            };
            if let Some(origin) = first.origin
                && of_name.iter().all(|p| p.origin == Some(origin))
            {
                self.all[i as usize].origin = origin;
            }
            // (Its version, if there is one of each: legacy names don't say
            // how many crates of a name there are.)
            if of_name.len() == 1 && ids.len() == 1 && id.is_some() {
                let p = self.package((*first).clone(), packages);
                self.place(i, p);
            }
        }
    }

    fn package(&mut self, p: Package, known: &mut HashMap<Package, u32>) -> u32 {
        *known.entry(p).or_insert_with_key(|p| {
            self.packages.push(p.clone());
            self.packages.len() as u32 - 1
        })
    }

    /// The crate `name` with stable ID `id`, of `package`: added, if it isn't
    /// known.
    fn add(&mut self, name: &str, id: Option<u64>, package: Option<u32>) -> u32 {
        // (By its ID, or, of one without, by where it is.)
        let same = |&&c: &&u32| {
            let there = package.is_some() && self.packages_of[c as usize] == package;
            match (id, self.all[c as usize].id) {
                (Some(id), Some(of)) => id == of,
                (Some(_), None) => there,
                (None, _) => self.packages_of[c as usize] == package,
            }
        };
        if let Some(&c) = self.by_name.get(name).and_then(|all| all.iter().find(same)) {
            if let Some(id) = id {
                self.all[c as usize].id = Some(id);
                self.by_id.entry(id).or_insert(c);
            }
            if let Some(p) = package {
                self.place(c, p);
            }
            return c;
        }
        let i = self.all.len() as u32;
        let p = package.map(|p| &self.packages[p as usize]);
        let origin = match p.map(|p| p.origin) {
            Some(Some(o)) => o,
            _ if STD_NAMES.contains(&name) => Origin::Std,
            _ => Origin::Unknown,
        };
        self.all.push(Crate {
            name: name.to_string(),
            version: p.and_then(|p| p.version.clone()),
            origin,
            id,
        });
        self.packages_of.push(package);
        self.by_name.entry(name.to_string()).or_default().push(i);
        if let Some(id) = id {
            self.by_id.entry(id).or_insert(i);
        }
        i
    }

    /// Crate `i` is `package`'s.
    fn place(&mut self, i: u32, package: u32) {
        let p = &self.packages[package as usize];
        let c = &mut self.all[i as usize];
        c.version.clone_from(&p.version);
        if let Some(origin) = p.origin
            && c.origin == Origin::Unknown
        {
            c.origin = origin;
        }
        self.packages_of[i as usize] = Some(package);
    }

    /// The crates known, in no order.
    pub fn all(&self) -> &[Crate] {
        &self.all
    }

    /// Whether there is any Rust in the program.
    pub fn is_rust(&self) -> bool {
        self.rust
    }

    fn package_at(&self, address: u64) -> Option<u32> {
        at(&self.lines, address)
    }

    fn unit_at(&self, address: u64) -> Option<Unit> {
        self.units.get(at(&self.pieces, address)? as usize).copied()
    }

    /// The crate whose unit has the code or data at `address`: for a
    /// generic function, the crate that caused it to be compiled.
    pub fn compiled_by(&self, address: u64) -> Option<&Crate> {
        self.all.get(self.unit_at(address)?.of? as usize)
    }

    /// The crate with the stable ID `id`.
    pub fn by_id(&self, id: u64) -> Option<&Crate> {
        self.all.get(*self.by_id.get(&id)? as usize)
    }

    /// The label of the crate the source file at `path` (absolute) is of,
    /// if its path says.
    pub fn label_of_file(&self, path: &str) -> Option<String> {
        let p = package(path);
        if p.origin == Some(Origin::Std) && p.name.is_none() {
            // (`library/core/src/...`)
            let path = path.replace('\\', "/");
            let name = path.get(p.root.len()..)?.split('/').next()?;
            return self.by_name.contains_key(name).then(|| name.to_string());
        }
        let known = |c: &usize| {
            let of = self.packages_of[*c].map(|i| &self.packages[i as usize]);
            of.is_some_and(|of| of.root == p.root)
        };
        let mut there = (0..self.all.len()).filter(known);
        match (there.next(), there.next()) {
            (Some(one), None) => Some(self.crate_label(&self.all[one])),
            _ => Some(match (p.name?, p.version) {
                (name, Some(version)) => format!("{} {version}", name.replace('-', "_")),
                (name, None) => name,
            }),
        }
    }

    /// Whose the symbol `name` (as shown: demangled) is, at `address` if it
    /// is known; `raw`: its name as mangled, if that is known. `None` for
    /// what isn't a symbol's name (`[section .rodata]`).
    pub fn owner(&self, name: &str, raw: Option<&str>, address: Option<u64>) -> Option<Owner<'_>> {
        let head = crate_of(name)?;
        let mangled = raw.filter(|r| turbonop_demangle::rust::is_rust(r));
        if !self.rust && mangled.is_none() {
            return Some(Owner::Namespace(head));
        }
        let unit = address.and_then(|a| self.unit_at(a));
        let of = |i: u32| &self.all[i as usize];
        // The crates whose symbols are at the address, by their names there.
        let there: Vec<u32> = address.map_or_else(Vec::new, |a| {
            let first = self.ids.partition_point(|i| i.0 < a);
            let ids = self.ids[first..].iter().take_while(|i| i.0 == a);
            ids.filter_map(|i| self.by_id.get(&i.1)).copied().collect()
        });
        let not_rust = match raw {
            Some(r) => mangled.is_none() && (r.starts_with("_Z") || r.starts_with("__Z")),
            None => there.is_empty() && unit.is_some_and(|u| u.foreign),
        };
        if not_rust {
            return Some(Owner::Namespace(head));
        }
        // Its own name's crate; or those of what is at the address.
        let mut head = head;
        let mut candidates: Vec<u32> = Vec::new();
        if let Some(r) = mangled
            && let Some((name, id)) = owner_of_mangled(r)
        {
            candidates.extend(id.and_then(|id| self.by_id.get(&id)));
            head = name;
        } else {
            let nameless = head.starts_with('[');
            candidates.extend(there.iter().filter(|&&c| nameless || of(c).name == head));
            candidates.sort_unstable();
            candidates.dedup();
        }
        if candidates.is_empty() {
            if head.starts_with(['[', '(']) {
                // (Named in no crate: a `#[no_mangle]` function, a constant
                // without a name. Its unit's.)
                return Some(match unit.and_then(|u| u.of) {
                    Some(c) => Owner::Crate(of(c)),
                    None => Owner::Namespace(head),
                });
            }
            candidates.extend(self.by_name.get(&head).into_iter().flatten());
        }
        // Which of several: where its source is, or its unit.
        if candidates.len() > 1
            && let Some(a) = address
        {
            let from = self.package_at(a);
            let mut there = candidates
                .iter()
                .filter(|&&c| from.is_some() && self.packages_of[c as usize] == from);
            let chosen = match (there.next(), there.next()) {
                (Some(&c), None) => Some(c),
                _ => unit.and_then(|u| u.of).filter(|c| candidates.contains(c)),
            };
            if let Some(c) = chosen {
                candidates = vec![c];
            }
        }
        Some(match candidates[..] {
            [] => Owner::Named(head),
            [one] => Owner::Crate(of(one)),
            _ => Owner::OneOf(candidates.iter().map(|&c| of(c)).collect()),
        })
    }

    /// The label `source` ([`Source::Crates`] or [`Source::CrateOrigins`])
    /// gives a symbol (see [`Crates::owner`]).
    pub fn label(
        &self,
        source: Source,
        name: &str,
        raw: Option<&str>,
        address: Option<u64>,
    ) -> Option<String> {
        self.owner(name, raw, address)
            .map(|o| self.label_of(source, &o))
    }

    /// The label `source` gives what is `owner`'s.
    pub fn label_of(&self, source: Source, owner: &Owner<'_>) -> String {
        match source {
            Source::CrateOrigins => owner.origin().map_or(NO_CRATE, Origin::label).to_string(),
            // (A program without Rust: its namespaces, as they are.)
            _ => match owner {
                Owner::Namespace(n) if !self.rust => n.clone(),
                Owner::Crate(c) => self.crate_label(c),
                o => o.label(),
            },
        }
    }

    /// A crate's name, with its version, or, if that isn't known and there
    /// are others of the name (but for a package's library and program), its
    /// stable ID (which v0 mangled names have).
    pub fn crate_label(&self, c: &Crate) -> String {
        let Some(id) =
            c.id.filter(|_| c.version.is_none() && c.origin != Origin::Std)
        else {
            return c.label();
        };
        let named = self.by_name.get(&c.name).map_or(&[][..], |all| all);
        let mut places = named.iter().map(|&c| self.packages_of[c as usize]);
        let first = places.next().flatten();
        if named.len() < 2 || first.is_some() && places.all(|p| p == first) {
            c.label()
        } else {
            format!("{} [{id:016x}]", c.name)
        }
    }

    /// The label `source` gives what the unit at `address` has that no
    /// symbol names, if the unit's crate is known.
    pub fn unit_label(&self, source: Source, address: u64) -> Option<String> {
        let c = self.compiled_by(address)?;
        Some(self.label_of(source, &Owner::Crate(c)))
    }
}

/// What `ranges` (by start, disjoint) has at `address`.
fn at(ranges: &[(u64, u64, u32)], address: u64) -> Option<u32> {
    let i = ranges.partition_point(|r| r.0 <= address).checked_sub(1)?;
    let r = ranges.get(i)?;
    (address < r.1).then_some(r.2)
}

/// The package of a source file no unit's crate is near (link-time
/// optimization leaves one unit): its `src` directory's.
fn source_root(mut p: Package) -> Option<Package> {
    let absolute = p.root.starts_with('/') || p.root.as_bytes().get(1) == Some(&b':');
    let src = p.root.find("/src/")?;
    p.root.truncate(src + "/src/".len());
    absolute.then_some(p)
}

/// `path`, from `directory` if it is relative.
fn joined(directory: &str, path: &str) -> String {
    let absolute = path.starts_with(['/', '\\']) || path.as_bytes().get(1) == Some(&b':');
    if absolute || directory.is_empty() {
        path.to_string()
    } else {
        format!("{}/{path}", directory.trim_end_matches('/'))
    }
}

/// A codegen unit's source as rustc names it, `src/lib.rs/@/<unit>`: its
/// parts.
fn split_unit(source: &str) -> Option<(&str, &str)> {
    source
        .rsplit_once("/@/")
        .or_else(|| source.rsplit_once("\\@\\"))
}

/// The crate a codegen unit's name has, and its stable ID
/// (`semver.d8e88031eb797ede-cgu.0`).
fn unit_crate(unit: &str) -> Option<(&str, u64)> {
    let (name, rest) = unit.split_once('.')?;
    let (id, _) = rest.split_once("-cgu.").or_else(|| rest.split_once('-'))?;
    let id = u64::from_str_radix(id, 16).ok()?;
    (!name.is_empty()).then_some((name, id))
}

/// The crate an object's name has, and its stable ID: what
/// `semver-53cc5f8c232e6c3d.semver.d8e88031eb797ede-cgu.0` ends with.
fn object_crate(object: &str) -> Option<(&str, u64)> {
    let (before, _) = object.rsplit_once("-cgu.")?;
    let name = before.rsplit_once('.')?.0;
    let start = name.rfind('.').map_or(0, |i| i + 1);
    unit_crate(object.get(start..)?)
}

/// The packages the paths in `data` are in, each once.
fn packages_mentioned(data: &[u8]) -> Vec<Package> {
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

/// The Rust symbols of a program, as its symbol table (or its PDB's
/// publics) name them.
fn rust_symbols(image: &AnyImage<'_>, debug: Option<&DebugInfo<'_>>) -> Vec<Named> {
    let mut out = Vec::new();
    let mut push = |address: u64, raw: &[u8]| {
        if let Ok(raw) = std::str::from_utf8(raw)
            && let Some((name, id)) = owner_of_mangled(raw)
        {
            out.push(Named { address, name, id });
        }
    };
    for s in image.symbols() {
        push(s.address, s.name);
    }
    if let Some(debug) = debug {
        for (address, raw) in debug.publics_matching(|n| n.starts_with(b"_")) {
            push(address, raw);
        }
    }
    out
}

#[cfg(test)]
#[path = "crates_tests.rs"]
mod tests;

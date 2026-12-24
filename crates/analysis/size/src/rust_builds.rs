//! The objects and libraries of a Rust program's two builds: their names
//! carry a build's hashes, and rustc numbers a crate's codegen units (or
//! names them by more hashes) anew, so that one build's names are none of
//! another's. What can be told of them is the crate: what is compared is
//! all of a crate's objects that have no counterpart by name.

use std::sync::Arc;

use rustc_hash::{FxHashMap, FxHashSet};

use crate::rollup::Rollup;

/// What a name is in any build of its crate, if it has a build's hash:
/// `shop-*.rcgu.o` of an object of rustc's (or a path or a library's member
/// that is one), `libshop-*.rlib` of a library.
///
/// ```
/// use turbonop_size::rust_builds::in_any_build;
/// let of = |name| in_any_build(name);
/// let unit = "/t/libshop-53cc5f8c232e6c3d.rlib(shop-53cc5f8c232e6c3d.shop.d8e88031eb797ede-cgu.0.rcgu.o)";
/// assert_eq!(of(unit).as_deref(), Some("shop-*.rcgu.o"));
/// assert_eq!(of("/t/libshop-53cc5f8c232e6c3d.rlib").as_deref(), Some("libshop-*.rlib"));
/// assert_eq!(of("/t/libshop.rlib"), None);
/// ```
pub fn in_any_build(name: &str) -> Option<String> {
    // (Nearly every label is a symbol's, and ends as none of these do.)
    let text = name.strip_suffix(')').unwrap_or(name);
    if let Some(object) = text.strip_suffix(".rcgu.o") {
        let file = object.rsplit(['/', '\\', '(']).next()?;
        return Some(format!("{}-*.rcgu.o", crate_of(file)?));
    }
    let (stem, extension) = text.rsplit_once('.')?;
    if !matches!(extension, "rlib" | "so" | "dylib" | "dll") {
        return None;
    }
    let file = stem.rsplit(['/', '\\']).next()?;
    let (library, hash) = file.rsplit_once('-')?;
    (is_hash(hash) && !library.is_empty()).then(|| format!("{library}-*.{extension}"))
}

/// The crate an object's name (without its `.rcgu.o`) says it is of:
/// `shop-53cc5f8c232e6c3d.shop.d8e88031eb797ede-cgu.0`, or an incremental
/// build's `shop-53cc5f8c232e6c3d.eigni9qic5b73yfr5l708hdtm.0luj5de`.
fn crate_of(object: &str) -> Option<&str> {
    // (Thin LTO's have it twice.)
    let object = object.trim_end_matches(".rcgu.o");
    let name = match object.rsplit_once("-cgu.") {
        Some((before, _)) => {
            let (before, _) = before.rsplit_once('.')?;
            before.rsplit('.').next()?
        }
        None => {
            let program = object.split('.').next()?;
            match program.rsplit_once('-') {
                Some((name, hash)) if is_hash(hash) => name,
                _ => program,
            }
        }
    };
    let named = |b: u8| b.is_ascii_alphanumeric() || b == b'_' || b == b'-' || b >= 0x80;
    (!name.is_empty() && name.bytes().all(named)).then_some(name)
}

/// Whether `text` is a hash as cargo has them in files' names.
fn is_hash(text: &str) -> bool {
    text.len() == 16 && text.bytes().all(|b| b.is_ascii_hexdigit())
}

/// Of the names of two builds, `old` and `new`, those with a build's hash
/// that only one of them has, by what they are in any build, where both
/// builds have such.
pub fn paired<'a>(
    old: impl Iterator<Item = &'a str>,
    new: impl Iterator<Item = &'a str>,
) -> FxHashMap<&'a str, String> {
    fn hashed<'a>(names: impl Iterator<Item = &'a str>) -> FxHashMap<&'a str, String> {
        let any = |name| Some((name, in_any_build(name)?));
        names.filter_map(any).collect()
    }
    let (mut old, mut new) = (hashed(old), hashed(new));
    old.retain(|name, _| new.remove(name).is_none());
    let of = |names: &FxHashMap<&str, String>| -> FxHashSet<String> {
        names.values().cloned().collect()
    };
    let (in_old, in_new) = (of(&old), of(&new));
    old.into_iter()
        .chain(new)
        .filter(|(_, any)| in_old.contains(any) && in_new.contains(any))
        .collect()
}

impl Rollup {
    /// Has the objects and libraries of a Rust program in this build and in
    /// `base`, another, compared by crate where their names can't be the
    /// same: those a build's hash is in the name of (see [`paired`]) become
    /// one label in each.
    pub fn pair_rust_builds(&mut self, base: &mut Rollup) {
        let (mut old, mut new) = (Vec::new(), Vec::new());
        base.hashed_names(0, &mut old);
        self.hashed_names(0, &mut new);
        let names = |names: &'_ [FxHashSet<Arc<str>>], level: usize| -> Vec<Arc<str>> {
            names.get(level).into_iter().flatten().cloned().collect()
        };
        let pairs: Vec<FxHashMap<Arc<str>, Arc<str>>> = (0..old.len().min(new.len()))
            .map(|level| {
                let (old, new) = (names(&old, level), names(&new, level));
                paired(old.iter().map(|n| &**n), new.iter().map(|n| &**n))
                    .into_iter()
                    .map(|(name, any)| (name.into(), any.into()))
                    .collect()
            })
            .collect();
        if pairs.iter().any(|level| !level.is_empty()) {
            self.rename(&pairs);
            base.rename(&pairs);
        }
    }

    /// Adds the names with a build's hash at each level to `out`.
    fn hashed_names(&self, level: usize, out: &mut Vec<FxHashSet<Arc<str>>>) {
        for (name, child) in &self.children {
            if in_any_build(name).is_some() {
                if out.len() <= level {
                    out.resize_with(level + 1, FxHashSet::default);
                }
                out[level].insert(Arc::clone(name));
            }
            child.hashed_names(level + 1, out);
        }
    }

    /// Gives labels their names in `to`, one map for each level; those then
    /// of one name are one.
    fn rename(&mut self, to: &[FxHashMap<Arc<str>, Arc<str>>]) {
        let Some((here, below)) = to.split_first() else {
            return;
        };
        if !here.is_empty() {
            for (name, child) in std::mem::take(&mut self.children) {
                let name = here.get(&name).cloned().unwrap_or(name);
                self.children.entry(name).or_default().merge(child);
            }
        }
        for child in self.children.values_mut() {
            child.rename(below);
        }
    }

    /// Adds `other`'s sizes, label by label.
    fn merge(&mut self, other: Rollup) {
        self.vm = self.vm.saturating_add(other.vm);
        self.file = self.file.saturating_add(other.file);
        if self.children.is_empty() {
            self.children = other.children;
            return;
        }
        for (name, child) in other.children {
            self.children.entry(name).or_default().merge(child);
        }
    }
}

#[cfg(test)]
#[path = "rust_builds_tests.rs"]
mod tests;

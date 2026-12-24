//! One part of an image, before and after: its size in two builds, and
//! which of its symbols, objects, libraries, sections, and COFF groups have
//! another size there, or are in one build only.
//!
//! It is told by names and sizes: a symbol whose size is the same may still
//! have other code ([`crate::symbol_diff`] compares one's).

use std::cmp::Reverse;
use std::collections::BTreeMap;

use serde::Serialize;
use turbonop_program_model::Size;
use turbonop_size::rust_builds;

use super::{Build, Kind, Match, Missing, Place, Request, Response, Share, examine, last};
use crate::size::Named;
use crate::types::Base;
use crate::{Error, Session};

/// What became of a part, or of something in it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum State {
    /// Only the new build has it.
    Added,
    /// Only the base has it.
    Removed,
    /// Both do, of other sizes; or (a part) with other things in it.
    Changed,
    /// Both do, and all sizes in it are the same.
    SameSizes,
}

/// A part in two builds.
#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Comparison {
    /// What it is.
    pub kind: Kind,
    /// Its name (the new build's, if both have it).
    pub name: String,
    /// What became of it.
    pub state: State,
    /// Why one build is said not to have it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub absence: Option<String>,
    /// It in the base.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub before: Option<Side>,
    /// It in the new build.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub after: Option<Side>,
    /// The sections it is in, of which it has more or less.
    pub section_changes: Changes,
    /// The COFF groups, likewise.
    pub group_changes: Changes,
    /// The libraries it is of, or made of.
    pub library_changes: Changes,
    /// Its objects.
    pub object_changes: Changes,
    /// Its symbols.
    pub symbol_changes: Changes,
    /// How its objects were built, where that isn't the same in both.
    pub build_changes: Vec<BuildChange>,
    /// How many of those there are.
    pub build_change_count: usize,
}

/// A part in one of two builds.
#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Side {
    /// Its name there.
    pub name: String,
    /// Its size.
    #[serde(flatten)]
    pub size: Size,
    /// The size of all that image's sections.
    pub of: Size,
    /// The section or group this is only the share of.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub within: Option<Share>,
    /// That no debug information was found, and what the answer rests on
    /// instead, if so.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub notes: Vec<String>,
}

/// What differs of one list.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Changes {
    /// What was added or removed, or has another size; what changed the most
    /// first.
    pub changed: Vec<Change>,
    /// How many there are.
    pub changed_count: usize,
    /// How many are the same in both.
    pub same_count: usize,
}

/// One thing of a part, before and after.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Change {
    /// Its name (the new build's, if both have it).
    pub name: String,
    /// The base's name for it, if that is another: a file elsewhere.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub old_name: Option<String>,
    /// A symbol's kind (`function`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub kind: Option<&'static str>,
    /// What became of it.
    pub state: State,
    /// It in the base.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub before: Option<Total>,
    /// It in the new build.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub after: Option<Total>,
}

/// How large something is, all of its name together.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Total {
    /// Their size.
    #[serde(flatten)]
    pub size: Size,
    /// How many have the name.
    pub copy_count: usize,
}

/// A way of building that only one of two builds has.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct BuildChange {
    /// Which has it.
    pub state: State,
    /// How.
    #[serde(flatten)]
    pub build: Build,
}

/// Compares a part of `request`'s image with that of `base`.
///
/// The base's is the one with the same name, or the same file's name.
///
/// # Errors
///
/// As [`super::compute`]'s, for either image; but a part that only one has
/// is an answer.
pub fn compute(
    session: &Session,
    request: &Request<'_>,
    base: &Base<'_>,
) -> Result<Comparison, Error> {
    let new = Request {
        limit: 0,
        ..*request
    };
    let old = Request {
        image: base.image,
        debug: base.debug,
        ..new
    };
    let not_found = |m: Missing| Error::NotFound(m.message);
    let (before, after) = match examine(session, &new, Match::Text)? {
        Ok(after) => (counterpart(session, &old, &after)?, Ok(after)),
        // (The new build may have it by the name the base's has.)
        Err(missing) => match examine(session, &old, Match::Text)? {
            Err(_) => return Err(not_found(missing)),
            Ok(before) => {
                let after = counterpart(session, &new, &before)?;
                (Ok(before), after)
            }
        },
    };
    // (One that could be any of several is not one that isn't there.)
    let (before, after, why) = match (before, after) {
        (Err(m), _) | (_, Err(m)) if m.several => return Err(not_found(m)),
        (Ok(before), Ok(after)) => return Ok(compared(Some(before), Some(after), None, request)),
        (Err(m), Ok(after)) => (None, Some(after), m.message),
        (Ok(before), Err(m)) => (Some(before), None, m.message),
        (Err(m), Err(_)) => return Err(not_found(m)),
    };
    Ok(compared(before, after, Some(why), request))
}

/// The part of `request`'s image that `other`, another image's, is there: of
/// its kind, with its name, or else its file's name.
fn counterpart(
    session: &Session,
    request: &Request<'_>,
    other: &Response,
) -> Result<Result<Response, Missing>, Error> {
    let by = |name: &str| {
        let request = Request {
            name,
            kind: Some(other.kind),
            ..*request
        };
        examine(session, &request, Match::Name)
    };
    match by(&other.name)? {
        Err(m) if !m.several && matches!(other.kind, Kind::Object | Kind::Library) => {
            let file = last(&other.name);
            Ok(by(&file)?.map_err(|again| if again.several { again } else { m }))
        }
        found => Ok(found),
    }
}

fn compared(
    before: Option<Response>,
    after: Option<Response>,
    absence: Option<String>,
    request: &Request<'_>,
) -> Comparison {
    let both = before.is_some() && after.is_some();
    let of = |r: &Option<Response>, list: fn(&Response) -> Items| r.as_ref().map(list);
    let list = |items: fn(&Response) -> Items, files: bool| {
        let (old, new) = (of(&before, items), of(&after, items));
        changes(old.unwrap_or_default(), new.unwrap_or_default(), files)
    };
    let mut sections = list(|r| places_of(&r.sections), false);
    let mut groups = list(|r| places_of(&r.groups), false);
    let mut libraries = list(|r| named_of(&r.libraries), true);
    let mut objects = list(|r| named_of(&r.objects), true);
    let mut symbols = list(
        |r| total((r.symbols.iter()).map(|s| (&*s.name, Some(s.kind), s.size))),
        false,
    );
    let builds_of = |r: &Option<Response>| r.as_ref().map(|r| r.builds.clone()).unwrap_or_default();
    let mut builds = build_changes(builds_of(&before), builds_of(&after));
    let build_count = builds.len();

    let size = |r: &Option<Response>| r.as_ref().map(|r| r.size);
    let differs = size(&before) != size(&after)
        || [&sections, &groups, &libraries, &objects, &symbols]
            .iter()
            .any(|c| c.changed_count > 0);
    let state = match (&before, &after) {
        (None, _) => State::Added,
        (_, None) => State::Removed,
        _ if differs => State::Changed,
        _ => State::SameSizes,
    };
    if request.limit != 0 {
        for all in [
            &mut sections,
            &mut groups,
            &mut libraries,
            &mut objects,
            &mut symbols,
        ] {
            all.changed.truncate(request.limit);
        }
        builds.truncate(request.limit);
    }
    let (kind, name) = match after.as_ref().or(before.as_ref()) {
        Some(r) => (r.kind, r.name.clone()),
        None => (Kind::Object, String::new()),
    };
    let side = |r: Response| Side {
        name: r.name,
        size: r.size,
        of: r.of,
        within: r.within,
        notes: r.notes,
    };
    Comparison {
        kind,
        name,
        state,
        absence: absence.filter(|_| !both),
        before: before.map(side),
        after: after.map(side),
        section_changes: sections,
        group_changes: groups,
        library_changes: libraries,
        object_changes: objects,
        symbol_changes: symbols,
        build_changes: builds,
        build_change_count: build_count,
    }
}

/// Things by their names (and a symbol's kind), those of one name together.
type Items = BTreeMap<(String, Option<&'static str>), Total>;

fn total<'a>(all: impl Iterator<Item = (&'a str, Option<&'static str>, Size)>) -> Items {
    let mut out = Items::new();
    for (name, kind, size) in all {
        let one = out.entry((name.to_string(), kind)).or_default();
        one.size += size;
        one.copy_count += 1;
    }
    out
}

fn places_of(all: &[Place]) -> Items {
    total(all.iter().map(|p| (&*p.name, None, p.size)))
}

fn named_of(all: &[Named]) -> Items {
    total(all.iter().map(|n| (&*n.name, None, n.size)))
}

/// What differs between `old` and `new`. `files`: they are files' names, so
/// that one elsewhere, if it is the only one with its file's name, is the
/// same one; and a Rust crate's, which have a build's hash in their names,
/// are compared together.
fn changes(mut old: Items, mut new: Items, files: bool) -> Changes {
    if files {
        pair_rust_builds(&mut old, &mut new);
    }
    let mut out = Changes::default();
    let mut add = |name: String, was, kind, before: Option<Total>, after: Option<Total>| {
        let state = match (before, after) {
            (None, _) => State::Added,
            (_, None) => State::Removed,
            (b, a) if b != a => State::Changed,
            _ => {
                out.same_count += 1;
                return;
            }
        };
        out.changed.push(Change {
            name,
            old_name: was,
            kind,
            state,
            before,
            after,
        });
    };
    let mut left = Items::new();
    for (key, after) in new {
        match old.remove(&key) {
            Some(before) => add(key.0, None, key.1, Some(before), Some(after)),
            None => {
                left.insert(key, after);
            }
        }
    }
    if files {
        let (olds, news) = (by_file(&old), by_file(&left));
        for (file, name) in news {
            let (Some(name), Some(Some(was))) = (name, olds.get(&file)) else {
                continue;
            };
            let (key, was) = ((name, None), (was.clone(), None));
            if let (Some(after), Some(before)) = (left.remove(&key), old.remove(&was)) {
                add(key.0, Some(was.0), None, Some(before), Some(after));
            }
        }
    }
    for ((name, kind), before) in old {
        add(name, None, kind, Some(before), None);
    }
    for ((name, kind), after) in left {
        add(name, None, kind, None, Some(after));
    }
    let moved = |c: &Change| {
        let of = |s: Option<Total>| s.unwrap_or_default().size;
        let (b, a) = (of(c.before), of(c.after));
        (b.file.abs_diff(a.file), b.vm.abs_diff(a.vm))
    };
    out.changed
        .sort_by(|a, b| (Reverse(moved(a)), &a.name).cmp(&(Reverse(moved(b)), &b.name)));
    out.changed_count = out.changed.len();
    out
}

/// Has the files a build's hash is in the name of, and that only one of `old`
/// and `new` has, be one of their crate's in each.
fn pair_rust_builds(old: &mut Items, new: &mut Items) {
    let names = |all: &Items| -> Vec<String> { all.keys().map(|k| k.0.clone()).collect() };
    let (before, after) = (names(old), names(new));
    let pairs = rust_builds::paired(
        before.iter().map(String::as_str),
        after.iter().map(String::as_str),
    );
    for (name, any) in pairs {
        for side in [&mut *old, &mut *new] {
            if let Some(size) = side.remove(&(name.to_string(), None)) {
                let one = side.entry((any.clone(), None)).or_default();
                one.size += size.size;
                one.copy_count += size.copy_count;
            }
        }
    }
}

/// The names in `all` by their files' names (`None`: several have it).
fn by_file(all: &Items) -> BTreeMap<String, Option<String>> {
    let mut out: BTreeMap<String, Option<String>> = BTreeMap::new();
    for (name, _) in all.keys() {
        out.entry(last(name))
            .and_modify(|one| *one = None)
            .or_insert_with(|| Some(name.clone()));
    }
    out
}

/// The ways of building that only one of `old` and `new` has.
fn build_changes(old: Vec<Build>, new: Vec<Build>) -> Vec<BuildChange> {
    let gone = old.iter().filter(|b| !new.contains(b));
    let come = new.iter().filter(|b| !old.contains(b));
    let one = |state| {
        move |build: &Build| BuildChange {
            state,
            build: build.clone(),
        }
    };
    gone.map(one(State::Removed))
        .chain(come.map(one(State::Added)))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn items(all: &[(&str, u64)]) -> Items {
        total(all.iter().map(|&(n, vm)| (n, None, Size::new(vm, vm))))
    }

    /// Files moved to another directory are the same ones, unless that isn't
    /// certain; the largest change is first.
    #[test]
    fn files_elsewhere_are_the_same_ones() {
        let old = [
            ("C:\\old\\a.obj", 10),
            ("C:\\old\\b.obj", 5),
            ("x/lib.rs", 1),
            ("y/lib.rs", 2),
        ];
        let new = [
            ("C:\\new\\A.obj", 30),
            ("C:\\new\\b.obj", 5),
            ("z/lib.rs", 1),
        ];
        let found = changes(items(&old), items(&new), true);
        let all: Vec<(&str, Option<&str>, State)> = (found.changed.iter())
            .map(|c| (&*c.name, c.old_name.as_deref(), c.state))
            .collect();
        assert_eq!(
            all,
            [
                ("C:\\new\\A.obj", Some("C:\\old\\a.obj"), State::Changed),
                ("y/lib.rs", None, State::Removed),
                ("x/lib.rs", None, State::Removed),
                ("z/lib.rs", None, State::Added),
            ]
        );
        assert_eq!((found.changed_count, found.same_count), (4, 1));
        // (Of what are no files, a name is all there is.)
        assert_eq!(changes(items(&old), items(&new), false).changed_count, 7);
    }

    /// A Rust crate's objects of two builds, whose names are never the same.
    #[test]
    fn a_crates_objects_are_compared_together() {
        let old = [
            (
                "shop-a4e97fb23164d66b.shop.36c822adaf339e28-cgu.0.rcgu.o",
                10,
            ),
            (
                "shop-a4e97fb23164d66b.shop.36c822adaf339e28-cgu.1.rcgu.o",
                5,
            ),
        ];
        let new = [(
            "shop-b432f2583442b491.20wcsc6tfn85jvzdfanlh6ybu.1hp8xkl.rcgu.o",
            16,
        )];
        let found = changes(items(&old), items(&new), true);
        assert_eq!(found.changed_count, 1);
        let one = &found.changed[0];
        assert_eq!((&*one.name, one.state), ("shop-*.rcgu.o", State::Changed));
        let of = |t: Option<Total>| t.map(|t| (t.size.vm, t.copy_count));
        assert_eq!(
            (of(one.before), of(one.after)),
            (Some((15, 2)), Some((16, 1)))
        );
    }

    /// Those of one name are counted together.
    #[test]
    fn copies_of_a_name() {
        let found = changes(items(&[("f", 4), ("f", 4)]), items(&[("f", 8)]), false);
        assert_eq!(found.changed[0].before.map(|s| s.copy_count), Some(2));
        assert_eq!(found.changed[0].state, State::Changed);
        assert_eq!(
            changes(items(&[("f", 4)]), items(&[("f", 4)]), false).same_count,
            1
        );
    }
}

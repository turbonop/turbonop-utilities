//! One type's layout in two builds, part by part.

use std::collections::HashMap;
use std::collections::VecDeque;

use serde::Serialize;
use turbonop_debuginfo::layout::{self, PartKind, is_anonymous};
use turbonop_debuginfo::{DebugInfo, TypeRef};

use super::catalog::Catalog;
use super::layout::{Layout, Part, Variant, VariantPart, When};
use crate::Error;

/// How a type's layout differs between two builds.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct LayoutDiff {
    /// Its name.
    pub name: String,
    /// Whether anything of its layout changed.
    pub differs: bool,
    /// What it was; none, if only the new build has it.
    pub before: Option<Outline>,
    /// What it is; none, if only the old build has it.
    pub after: Option<Outline>,
    /// Its parts that are always there, and its holes: in the new build's
    /// order, each that is gone after what it was after.
    pub parts: Vec<PartDiff>,
    /// What depends on which variant is live (a Rust enum's).
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub variant_parts: Vec<VariantPartDiff>,
}

/// A layout, without its parts. (See [`Layout`]'s members.)
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
#[allow(missing_docs)]
pub struct Outline {
    /// None, if it isn't recorded.
    pub size: Option<u64>,
    pub is_union: bool,
    pub waste: u64,
    pub padding: u64,
    pub bit_padding: u64,
    pub incomplete: bool,
}

/// What became of a part, or a variant.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum Change {
    /// Only the new build has it.
    Added,
    /// Only the old build has it.
    Removed,
    /// It is at another offset, or bit.
    Moved,
    /// It has another size.
    Resized,
    /// It has another type.
    Retyped,
    /// Its type is the same by name, but is laid out otherwise.
    TypeChanged,
    /// The variant is live for other values of the discriminant.
    WhenChanged,
}

/// A part in the two builds: the same one by its name (a base's or a
/// member's), or by what it is (a table's pointer); a hole, by what it
/// follows.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct PartDiff {
    /// What became of it: empty, if nothing.
    pub changes: Vec<Change>,
    /// What it was.
    pub before: Option<Part>,
    /// What it is.
    pub after: Option<Part>,
}

/// A part that is one of several variants at a time, in the two builds.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct VariantPartDiff {
    /// What tells them apart, if there is such a thing in either.
    pub discriminant: Option<PartDiff>,
    /// The variants, by name: in the new build's order, each that is gone
    /// after what it was after.
    pub variants: Vec<VariantDiff>,
}

/// A variant in the two builds.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct VariantDiff {
    /// Its name.
    pub name: String,
    /// What became of it (its members aside): empty, if nothing.
    pub changes: Vec<Change>,
    /// What it was.
    pub before: Option<VariantState>,
    /// What it is.
    pub after: Option<VariantState>,
    /// Its members.
    pub parts: Vec<PartDiff>,
}

/// A variant, without its members. (See [`Variant`]'s.)
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[allow(missing_docs)]
pub struct VariantState {
    pub when: Option<When>,
    pub uninhabited: bool,
}

/// A build: its debug information, and its types.
type Build<'a, 'd> = (&'a DebugInfo<'d>, &'a Catalog);

/// How the type `name` names in either build (the new one's, if it does in
/// both) differs between them.
pub(super) fn layout_diff(
    name: &str,
    old: Build<'_, '_>,
    new: Build<'_, '_>,
) -> Result<LayoutDiff, Error> {
    let (before, after) = match new.1.look_for(name)? {
        Some(after) => (counterpart(after, old.1), Some(after)),
        None => {
            let before = old.1.look_for(name)?.ok_or_else(|| {
                Error::NotFound(format!("no type named '{name}' in either build"))
            })?;
            (Some(before), counterpart(before, new.1))
        }
    };
    if let Some(l) = before.or(after).filter(|l| is_anonymous(&l.name)) {
        return Err(Error::NotFound(format!(
            "{}: a type with no name of its own can't be told from others across builds",
            l.name
        )));
    }
    // (Its parts' types are named only in its own layout.)
    let read = |debug: &DebugInfo<'_>, l: Option<&layout::Layout>| {
        l.map(|l| Layout::of(debug, debug.layout(l.ty).as_ref().unwrap_or(l)))
    };
    let mut types = Types {
        old: old.0,
        new: new.0,
        same: HashMap::new(),
    };
    Ok(compare(
        read(old.0, before).as_ref(),
        read(new.0, after).as_ref(),
        &mut |before, after| types.same(before, after),
    ))
}

/// The type of `others` that `l`, another build's, is: by its key; or by
/// its name, if one has it (a PDB and DWARF have other keys).
fn counterpart<'a>(l: &layout::Layout, others: &'a Catalog) -> Option<&'a layout::Layout> {
    others.iter().find(|o| o.key == l.key).or_else(|| {
        let mut named = others.iter().filter(|o| o.name == l.name);
        named.next().filter(|_| named.next().is_none())
    })
}

/// The types that two builds' parts have, compared: by both their
/// references.
struct Types<'a, 'old, 'new> {
    old: &'a DebugInfo<'old>,
    new: &'a DebugInfo<'new>,
    /// Whether they are the same; those being compared, too (a damaged
    /// type can be in itself).
    same: HashMap<(u64, u64), bool>,
}

/// How deep types are looked into: far past what programs have.
const DEEPEST: usize = 64;

impl Types<'_, '_, '_> {
    /// Whether two types are laid out alike, and all that is in them.
    fn same(&mut self, before: u64, after: u64) -> bool {
        self.same_within(before, after, 0)
    }

    fn same_within(&mut self, before: u64, after: u64, depth: usize) -> bool {
        if let Some(&known) = self.same.get(&(before, after)) {
            return known;
        }
        self.same.insert((before, after), true);
        let layouts = (
            self.old.layout(TypeRef(before)),
            self.new.layout(TypeRef(after)),
        );
        let same = match layouts {
            (Some(old), Some(new)) => {
                old.is_like(&new, true)
                    && (depth == DEEPEST || {
                        let old = Layout::of(self.old, &old);
                        let new = Layout::of(self.new, &new);
                        every_part(&old)
                            .zip(every_part(&new))
                            .filter_map(|(a, b)| a.expand.zip(b.expand))
                            .all(|(a, b)| self.same_within(a, b, depth + 1))
                    })
            }
            // (No definition to compare: not known to have changed.)
            _ => true,
        };
        self.same.insert((before, after), same);
        same
    }
}

fn every_part(l: &Layout) -> impl Iterator<Item = &Part> {
    let variants = l.variant_parts.iter().flat_map(|v| &v.variants);
    l.parts.iter().chain(variants.flat_map(|v| &v.parts))
}

/// Whether two parts' types, by their references, are laid out alike.
type SameTypes<'a> = dyn FnMut(u64, u64) -> bool + 'a;

/// How `before` and `after` (one at least) differ.
fn compare(
    before: Option<&Layout>,
    after: Option<&Layout>,
    same_types: &mut SameTypes<'_>,
) -> LayoutDiff {
    let parts_of = |l: Option<&Layout>| l.map(|l| l.parts.clone()).unwrap_or_default();
    let parts = compare_parts(parts_of(before), parts_of(after), same_types);
    let variants_of = |l: Option<&Layout>| l.map(|l| l.variant_parts.clone()).unwrap_or_default();
    let (mut old, mut new) = (
        variants_of(before).into_iter(),
        variants_of(after).into_iter(),
    );
    let mut variant_parts = Vec::new();
    loop {
        let pair = (old.next(), new.next());
        if pair == (None, None) {
            break;
        }
        variant_parts.push(compare_variant_parts(pair.0, pair.1, same_types));
    }
    let outline = |l: &Layout| Outline {
        size: l.size,
        is_union: l.is_union,
        waste: l.waste,
        padding: l.padding,
        bit_padding: l.bit_padding,
        incomplete: l.incomplete,
    };
    let (before_outline, after_outline) = (before.map(outline), after.map(outline));
    let differs = |p: &PartDiff| !p.changes.is_empty();
    LayoutDiff {
        name: after.or(before).map(|l| l.name.clone()).unwrap_or_default(),
        differs: before_outline != after_outline
            || parts.iter().any(differs)
            || variant_parts.iter().any(|v| {
                v.discriminant.as_ref().is_some_and(differs)
                    || v.variants
                        .iter()
                        .any(|v| !v.changes.is_empty() || v.parts.iter().any(differs))
            }),
        before: before_outline,
        after: after_outline,
        parts,
        variant_parts,
    }
}

fn compare_variant_parts(
    before: Option<VariantPart>,
    after: Option<VariantPart>,
    same_types: &mut SameTypes<'_>,
) -> VariantPartDiff {
    let split =
        |v: Option<VariantPart>| v.map_or((None, Vec::new()), |v| (v.discriminant, v.variants));
    let ((old_tag, old), (new_tag, new)) = (split(before), split(after));
    let names = |all: &[Variant]| all.iter().map(|v| Some(v.name.clone())).collect::<Vec<_>>();
    let mut pairs = vec![None; new.len()];
    match_up(&names(&old), &names(&new), &mut pairs);
    let state = |v: &Variant| VariantState {
        when: v.when.clone(),
        uninhabited: v.uninhabited,
    };
    let mut variants = Vec::new();
    for (old, new) in in_order(old, new, &pairs) {
        let (before, after) = (old.as_ref().map(state), new.as_ref().map(state));
        let changes = match (&before, &after) {
            (None, _) => vec![Change::Added],
            (_, None) => vec![Change::Removed],
            (Some(a), Some(b)) if a.when != b.when => vec![Change::WhenChanged],
            _ => Vec::new(),
        };
        let name = new.as_ref().or(old.as_ref()).map(|v| v.name.clone());
        let members = |v: Option<Variant>| v.map(|v| v.parts).unwrap_or_default();
        variants.push(VariantDiff {
            name: name.unwrap_or_default(),
            changes,
            before,
            after,
            parts: compare_parts(members(old), members(new), same_types),
        });
    }
    VariantPartDiff {
        discriminant: (old_tag.is_some() || new_tag.is_some())
            .then(|| part_diff(old_tag, new_tag, same_types)),
        variants,
    }
}

fn compare_parts(
    before: Vec<Part>,
    after: Vec<Part>,
    same_types: &mut SameTypes<'_>,
) -> Vec<PartDiff> {
    let pairs = pair_parts(&before, &after);
    in_order(before, after, &pairs)
        .into_iter()
        .map(|(before, after)| part_diff(before, after, same_types))
        .collect()
}

fn part_diff(
    before: Option<Part>,
    after: Option<Part>,
    same_types: &mut SameTypes<'_>,
) -> PartDiff {
    let changes = match (&before, &after) {
        (None, _) => vec![Change::Added],
        (_, None) => vec![Change::Removed],
        (Some(a), Some(b)) => {
            let mut changes = Vec::new();
            if (a.offset, a.bit) != (b.offset, b.bit) {
                changes.push(Change::Moved);
            }
            if (a.size, a.bits) != (b.size, b.bits) {
                changes.push(Change::Resized);
            }
            if a.type_name != b.type_name {
                changes.push(Change::Retyped);
            } else if let Some((a, b)) = a.expand.zip(b.expand)
                && !same_types(a, b)
            {
                changes.push(Change::TypeChanged);
            }
            changes
        }
    };
    PartDiff {
        changes,
        before,
        after,
    }
}

/// For each of `after`, which of `before` it is.
fn pair_parts(before: &[Part], after: &[Part]) -> Vec<Option<usize>> {
    let mut pairs = vec![None; after.len()];
    // By name and type, and then by name alone; tables' pointers by what
    // they are.
    let key = |p: &Part| {
        (!p.kind.is_padding()).then(|| (p.kind.label(), p.name.clone(), p.type_name.clone()))
    };
    let keys = |all: &[Part]| all.iter().map(key).collect::<Vec<_>>();
    match_up(&keys(before), &keys(after), &mut pairs);
    let name = |p: &Part| {
        let named = p.kind == PartKind::Member && !p.name.is_empty();
        named.then(|| p.name.clone())
    };
    let names = |all: &[Part]| all.iter().map(name).collect::<Vec<_>>();
    match_up(&names(before), &names(after), &mut pairs);
    // Holes, by the part they follow (by its place in `before`), and there
    // by their kinds; the one at the end is the one at the end.
    let holes = |all: &[Part], place: &dyn Fn(usize) -> Option<usize>| {
        let mut follows = None;
        let mut keys = Vec::with_capacity(all.len());
        for (i, p) in all.iter().enumerate() {
            keys.push(match p.kind {
                PartKind::TailPadding => Some((p.kind.label(), None)),
                kind if kind.is_padding() => match follows {
                    // (After a part that is new: a new hole.)
                    Some(None) => None,
                    Some(place) => Some((kind.label(), place)),
                    None => Some((kind.label(), None)),
                },
                _ => {
                    follows = Some(place(i));
                    None
                }
            });
        }
        keys
    };
    let (old, new) = (holes(before, &Some), holes(after, &|i| pairs[i]));
    match_up(&old, &new, &mut pairs);
    pairs
}

/// Pairs those of `after` that aren't paired (`pairs`: with which of
/// `before`) with those of `before` that aren't, whose keys are the same:
/// in order, where several have one. (What has no key, `None`, is paired
/// with nothing.)
fn match_up<K: Eq + std::hash::Hash>(
    before: &[Option<K>],
    after: &[Option<K>],
    pairs: &mut [Option<usize>],
) {
    let mut taken = vec![false; before.len()];
    for &i in pairs.iter().flatten() {
        taken[i] = true;
    }
    let mut free: HashMap<&K, VecDeque<usize>> = HashMap::new();
    for (i, key) in before.iter().enumerate() {
        if let Some(key) = key
            && !taken[i]
        {
            free.entry(key).or_default().push_back(i);
        }
    }
    for (key, pair) in after.iter().zip(pairs) {
        if let Some(key) = key
            && pair.is_none()
        {
            *pair = free.get_mut(key).and_then(VecDeque::pop_front);
        }
    }
}

/// `before` and `after`, paired as `pairs` says: in the order of `after`,
/// each of `before` that is gone after what it was after.
fn in_order<T>(
    before: Vec<T>,
    after: Vec<T>,
    pairs: &[Option<usize>],
) -> Vec<(Option<T>, Option<T>)> {
    // Where each of `before` is in `after`.
    let mut now = vec![None; before.len()];
    for (j, pair) in pairs.iter().enumerate() {
        if let Some(i) = *pair {
            now[i] = Some(j);
        }
    }
    let mut first = Vec::new();
    let mut gone: Vec<Vec<T>> = after.iter().map(|_| Vec::new()).collect();
    let mut kept: Vec<Option<T>> = after.iter().map(|_| None).collect();
    let mut last = None;
    for (old, now) in before.into_iter().zip(now) {
        match (now, last) {
            (Some(j), _) => {
                kept[j] = Some(old);
                last = now;
            }
            (None, None) => first.push(old),
            (None, Some(j)) => gone[j].push(old),
        }
    }
    let mut out: Vec<(Option<T>, Option<T>)> =
        first.into_iter().map(|old| (Some(old), None)).collect();
    for ((old, new), gone) in kept.into_iter().zip(after).zip(gone) {
        out.push((old, Some(new)));
        out.extend(gone.into_iter().map(|old| (Some(old), None)));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn part(kind: PartKind, name: &str, offset: u64, size: u64) -> Part {
        Part {
            offset: Some(offset),
            size: Some(size),
            bit: None,
            bits: None,
            kind,
            name: name.into(),
            type_name: String::new(),
            expand: None,
        }
    }

    fn compared(before: Vec<Part>, after: Vec<Part>) -> Vec<(String, Vec<Change>)> {
        compare_parts(before, after, &mut |_, _| true)
            .into_iter()
            .map(|p| {
                let one = p.after.or(p.before).unwrap();
                (format!("{}{}", one.kind.label(), one.name), p.changes)
            })
            .collect()
    }

    #[test]
    fn a_table_s_pointer_comes_first() {
        let x = |offset| part(PartKind::Member, "x", offset, 4);
        assert_eq!(
            compared(vec![x(0)], vec![part(PartKind::VfPtr, "", 0, 8), x(8)]),
            [
                ("vfptr".into(), vec![Change::Added]),
                ("memberx".into(), vec![Change::Moved]),
            ]
        );
    }

    /// Members with no name of their own (an anonymous union's) pair in
    /// order; a hole follows the part it followed; parts gone from the
    /// start come first.
    #[test]
    fn parts_without_names() {
        let member = |name: &str, offset| part(PartKind::Member, name, offset, 1);
        let hole = |offset, size| part(PartKind::Padding, "", offset, size);
        assert_eq!(
            compared(
                vec![member("a", 0), member("", 1), hole(2, 2), member("", 4)],
                vec![
                    member("", 0),
                    hole(1, 3),
                    member("", 4),
                    hole(5, 1),
                    member("", 6)
                ],
            ),
            [
                ("membera".into(), vec![Change::Removed]),
                ("member".into(), vec![Change::Moved]),
                ("padding".into(), vec![Change::Moved, Change::Resized]),
                ("member".into(), vec![]),
                ("padding".into(), vec![Change::Added]),
                ("member".into(), vec![Change::Added]),
            ]
        );
    }

    #[test]
    fn a_bitfield_grows() {
        let bits = |bit, bits| Part {
            bit: Some(bit),
            bits: Some(bits),
            ..part(PartKind::Member, "b", 0, 4)
        };
        assert_eq!(
            compared(vec![bits(3, 5)], vec![bits(3, 6)]),
            [("memberb".into(), vec![Change::Resized])]
        );
    }
}

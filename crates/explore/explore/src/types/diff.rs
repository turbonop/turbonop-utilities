//! Two builds' types compared.

use serde::Serialize;
use turbonop_debuginfo::DebugInfo;
use turbonop_debuginfo::layout::{Layout, compare};

use super::catalog::Catalog;

/// How a build's types differ from another's.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Diff {
    /// Those whose layout changed, the largest change in size first (as
    /// many as were asked for: so the others).
    pub changed: Vec<Changed>,
    /// How many there are.
    pub changed_count: usize,
    /// Those only the new build has.
    pub added: Vec<TypeSize>,
    /// How many there are.
    pub added_count: usize,
    /// Those only the old build has.
    pub removed: Vec<TypeSize>,
    /// How many there are.
    pub removed_count: usize,
}

/// A type whose layout changed.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
#[allow(missing_docs)]
pub struct Changed {
    pub name: String,
    pub old_size: u64,
    pub new_size: u64,
    pub old_waste: u64,
    pub new_waste: u64,
}

/// A type, and its size.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[allow(missing_docs)]
pub struct TypeSize {
    pub name: String,
    pub size: u64,
}

/// What of `old` changed in `new`.
pub(super) fn diff(
    (old_debug, old): (&DebugInfo<'_>, &Catalog),
    (new_debug, new): (&DebugInfo<'_>, &Catalog),
    limit: usize,
) -> Diff {
    // (PDB layouts' parts are named only in a type's own layout: read for
    // the types that are otherwise the same.)
    let pdb = |d: &DebugInfo<'_>| matches!(d, DebugInfo::Pdb(_));
    let named = !pdb(old_debug) && !pdb(new_debug);
    let d = compare(old, new, |o, n| {
        o.is_like(n, named)
            && (named || {
                let (o, n) = (old_debug.layout(o.ty), new_debug.layout(n.ty));
                o.zip(n).is_some_and(|(o, n)| o.is_like(&n, true))
            })
    });
    let sized = |all: &[&Layout]| {
        let one = |l: &&Layout| TypeSize {
            name: l.name.clone(),
            size: l.size,
        };
        all.iter().take(limit).map(one).collect()
    };
    Diff {
        changed: d
            .changed
            .iter()
            .take(limit)
            .map(|(o, n)| Changed {
                name: n.name.clone(),
                old_size: o.size,
                new_size: n.size,
                old_waste: o.waste(),
                new_waste: n.waste(),
            })
            .collect(),
        changed_count: d.changed.len(),
        added: sized(&d.added),
        added_count: d.added.len(),
        removed: sized(&d.removed),
        removed_count: d.removed.len(),
    }
}

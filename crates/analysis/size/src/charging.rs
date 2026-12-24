//! Data that nothing labels, charged to the code that refers to it.

use turbonop_hash::Map as HashMap;
use turbonop_image::{AnyImage, ImageView};
use turbonop_listing::disasm::{Arch, Reference, references_in_image};

use crate::rangemap::{DualMap, Label};

/// A symbol of an image, for what [`charge`] leaves out.
#[derive(Clone, Copy, Debug)]
pub struct Named<'d> {
    pub start: u64,
    pub end: u64,
    /// Its name as the symbol table has it, without the `_` Mach-O puts
    /// before C names.
    pub name: &'d [u8],
    /// Whether the linker allows one definition of it in the program: other
    /// objects may refer to it, and only one defines it. (Not a local symbol,
    /// which only its own object can refer to, nor a weak one, which whoever
    /// refers to it usually defines too: a template's or an inline function's
    /// data.)
    pub strong: bool,
}

impl Named<'_> {
    /// Whether it is a vtable that one object defines: only [`vtables`] knows
    /// which. (The debug information clang writes describes a class's vtable
    /// in each unit that uses the class.)
    pub fn is_strong_vtable(&self) -> bool {
        self.strong && self.name.starts_with(b"_ZTV")
    }
}

/// The size of each of `names` by its address, for the variables the debug
/// information locates; without the vtables only [`vtables`] can place.
pub fn sizes(names: &[Named<'_>]) -> HashMap<u64, u64> {
    let mut sizes = HashMap::default();
    for n in names.iter().filter(|n| n.end > n.start) {
        let size = if n.is_strong_vtable() {
            0
        } else {
            n.end - n.start
        };
        sizes.entry(n.start).or_insert(size);
    }
    sizes
}

/// Which named data [`charge`] leaves to what else says whose it is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LeaveOut {
    /// None: only what no symbol names is unlabeled (`symbols`).
    Nothing,
    /// What another object may define: that a unit's code refers to a table
    /// doesn't make it that unit's (`compileunits`).
    Strong,
    /// All that has a name: a table is no line's (`inlines`).
    Named,
}

impl LeaveOut {
    /// The ranges of `names` it leaves out.
    pub fn ranges<'n>(self, names: &'n [Named<'_>]) -> impl Iterator<Item = (u64, u64)> + 'n {
        names
            .iter()
            .filter(move |n| match self {
                LeaveOut::Nothing => false,
                LeaveOut::Strong => n.strong,
                LeaveOut::Named => true,
            })
            .map(|n| (n.start, n.end))
    }
}

/// The fewest functions worth another thread to read.
const MIN_FUNCTIONS: usize = 64;

/// What an image's code is.
#[derive(Clone, Copy, Debug)]
pub struct Code {
    pub arch: Arch,
    /// See `turbonop_isa_code::Mode`.
    pub position_independent: bool,
    /// See [`references_in_image`].
    pub image_base: Option<u64>,
}

impl Code {
    /// What each of `functions` (its address, and its code) refers to, in
    /// order, of what `keep` keeps: read on every core.
    pub fn references(
        self,
        functions: &[(u64, &[u8])],
        keep: impl Fn(&Reference) -> bool + Sync,
    ) -> Vec<Reference> {
        turbonop_par::map_chunks(functions, MIN_FUNCTIONS, |part| {
            let mut out = Vec::new();
            for &(at, code) in part {
                references_in_image(
                    self.arch,
                    self.position_independent,
                    code,
                    at,
                    self.image_base,
                    &mut out,
                );
            }
            out.retain(&keep);
            out
        })
    }
}

/// Charges what `refs` refer to, where `map` labels nothing yet, to whoever
/// `map` gives the referring instruction: each referenced address to the
/// first reference to it (in `refs`' order), up to the next referenced
/// address, the next labeled range, or the end of the `loaded` range
/// (`[start, end)`, a section) it is in, whichever is first. Addresses in
/// no loaded range are skipped.
///
/// `pieces` (sorted by start, `[start, end)`; may be empty) are what the
/// debug information says each object contributed: a reference never
/// charges past the end of the piece it is in, nor into the next piece
/// (another object's data is not its referrer's, nor its neighbor's).
pub fn charge(
    map: &mut DualMap,
    base: &DualMap,
    refs: &[Reference],
    loaded: &[(u64, u64)],
    pieces: &[(u64, u64)],
) {
    let mut wanted: Vec<(u64, Label)> = refs
        .iter()
        .filter(|r| map.vm.get(r.to).is_none())
        .filter_map(|r| Some((r.to, map.vm.get(r.from)?.label)))
        .collect();
    // Stable: the first reference to an address stays first.
    wanted.sort_by_key(|w| w.0);
    wanted.dedup_by_key(|w| w.0);
    for (i, &(to, label)) in wanted.iter().enumerate() {
        let Some(&(_, mut end)) = loaded.iter().find(|(s, e)| to >= *s && to < *e) else {
            continue;
        };
        if let Some(next) = wanted.get(i + 1) {
            end = end.min(next.0);
        }
        // The piece it is in ends it, or else the next piece's start.
        let p = pieces.partition_point(|&(s, _)| s <= to);
        if let Some(&(_, e)) = p.checked_sub(1).and_then(|p| pieces.get(p))
            && to < e
        {
            end = end.min(e);
        }
        if let Some(&(s, _)) = pieces.get(p) {
            end = end.min(s);
        }
        if let Some(e) = map.vm.overlapping(to, end).next() {
            end = end.min(e.start);
        }
        map.add_vm(to, end, label, base);
    }
}

/// Takes the references into `ranges` (`[start, end)`, in any order) out of
/// `refs`, and gives the ranges as [`charge`]'s `pieces`, so that nothing
/// referred to before one runs on into it. A range's references into itself
/// stay: a function's jump table is its own.
pub fn leave_out(
    refs: &mut Vec<Reference>,
    ranges: impl Iterator<Item = (u64, u64)>,
) -> Vec<(u64, u64)> {
    let mut sorted: Vec<(u64, u64)> = ranges.filter(|(start, end)| start < end).collect();
    sorted.sort_unstable();
    let mut merged: Vec<(u64, u64)> = Vec::new();
    for (start, end) in sorted {
        match merged.last_mut() {
            Some(last) if start < last.1 => last.1 = last.1.max(end),
            _ => merged.push((start, end)),
        }
    }
    let within = |at: u64| {
        let after = merged.partition_point(|&(start, _)| start <= at);
        let last = after.checked_sub(1)?;
        merged.get(last).filter(|&&(_, end)| at < end)
    };
    refs.retain(|r| within(r.to).is_none_or(|own| within(r.from) == Some(own)));
    merged
}

/// Whether the function `name` (mangled as Itanium's C++ ABI has it) is a
/// member of the class whose vtable is `_ZTV` and `class`.
fn is_member(name: &[u8], class: &[u8]) -> bool {
    let nested = class
        .strip_prefix(b"N")
        .and_then(|c| c.strip_suffix(b"E"))
        .unwrap_or(class);
    let Some(mut name) = name.strip_prefix(b"_ZN") else {
        return false;
    };
    // (A member's qualifiers come first: `K` of a const one.)
    while let [b'r' | b'V' | b'K' | b'R' | b'O', rest @ ..] = name {
        name = rest;
    }
    !nested.is_empty() && name.starts_with(nested)
}

/// Charges C++ classes' vtables (and their type information) that `map`
/// labels nothing yet to the compile unit that defines them. The debug
/// information doesn't say which does (clang's describes a vtable in every
/// unit that uses it), but the C++ ABI does: a class with a
/// virtual function defined out of line (its key function: the first) has its
/// vtable where that function is, as a strong symbol. So each strong vtable is
/// the unit's that has the strong member functions of the class it points
/// to, if they are all one unit's; else no one's.
///
/// `data` is the image (`wide`: of 64 bits), `names` its symbols, and `moved`
/// what is added to its addresses in the maps.
pub fn vtables(
    map: &mut DualMap,
    base: &DualMap,
    data: &[u8],
    wide: bool,
    names: &[Named<'_>],
    moved: u64,
) {
    let wanted: Vec<(&Named<'_>, &[u8])> = names
        .iter()
        .filter(|n| n.is_strong_vtable() && map.vm.get(n.start.saturating_add(moved)).is_none())
        .filter_map(|n| Some((n, n.name.strip_prefix(b"_ZTV")?)))
        .collect();
    if wanted.is_empty() {
        return;
    }
    let Ok(image) = AnyImage::parse(data) else {
        return;
    };
    // Each address's strong function, `None` where folding has left several.
    let mut functions: HashMap<u64, Option<&[u8]>> = HashMap::default();
    // What else goes with a class's vtable.
    let mut others: HashMap<&[u8], Vec<(u64, u64)>> = HashMap::default();
    for n in names.iter().filter(|n| n.strong) {
        if n.name.starts_with(b"_ZN") {
            functions
                .entry(n.start)
                .and_modify(|f| *f = f.filter(|&f| f == n.name))
                .or_insert(Some(n.name));
        }
        for prefix in [&b"_ZTI"[..], b"_ZTS", b"_ZTT"] {
            if let Some(class) = n.name.strip_prefix(prefix) {
                others.entry(class).or_default().push((n.start, n.end));
            }
        }
    }
    let slots = image.pointer_slots();
    for (table, class) in wanted {
        let words = turbonop_image::initializers::relocated_words(
            &image,
            table.start,
            table.end,
            wide,
            &slots,
        );
        let mut units = words
            .iter()
            .filter(|(_, target)| {
                let function = functions.get(target).copied().flatten();
                function.is_some_and(|f| is_member(f, class))
            })
            .map(|(_, target)| map.vm.get(target.saturating_add(moved)).map(|e| e.label));
        let Some(Some(unit)) = units.next() else {
            continue;
        };
        if units.any(|u| u != Some(unit)) {
            continue;
        }
        let with = others.get(class).into_iter().flatten().copied();
        for (start, end) in std::iter::once((table.start, table.end)).chain(with) {
            let (start, end) = (start.saturating_add(moved), end.saturating_add(moved));
            map.add_vm(start, end, unit, base);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn members_of_a_class() {
        for (name, class) in [
            ("_ZNK4shop6Circle4areaEv", "N4shop6CircleE"),
            ("_ZN4shop6CircleD0Ev", "N4shop6CircleE"),
            ("_ZNK6Circle4areaEv", "6Circle"),
            ("_ZNKSt9exception4whatEv", "St9exception"),
        ] {
            assert!(is_member(name.as_bytes(), class.as_bytes()), "{name}");
        }
        for (name, class) in [
            ("_ZNK4shop5Shape4areaEv", "N4shop6CircleE"),
            ("_ZThn16_NK4shop6Circle8discountEv", "N4shop6CircleE"),
            ("__cxa_pure_virtual", "N4shop6CircleE"),
            ("_ZN4shop3addEii", ""),
            ("_ZN", "NE"),
        ] {
            assert!(!is_member(name.as_bytes(), class.as_bytes()), "{name}");
        }
    }

    #[test]
    fn references_into_ranges_are_left_out() {
        let mut refs: Vec<Reference> = [0x0F, 0x10, 0x17, 0x18, 0x1F, 0x20, 0x30]
            .iter()
            .map(|&to| Reference { from: 0, to })
            .collect();
        // In any order, overlapping, touching, and empty.
        let ranges = [(0x18, 0x20), (0x30, 0x30), (0x10, 0x18), (0x12, 0x14)];
        let left_out = leave_out(&mut refs, ranges.into_iter());
        assert_eq!(left_out, [(0x10, 0x18), (0x18, 0x20)]);
        let to: Vec<u64> = refs.iter().map(|r| r.to).collect();
        assert_eq!(to, [0x0F, 0x20, 0x30]);
        // A function's own jump table.
        let own = Reference { from: 4, to: 12 };
        let other = Reference { from: 4, to: 18 };
        let mut refs = vec![own, other];
        leave_out(&mut refs, [(0, 16), (16, 20)].into_iter());
        assert_eq!(refs.iter().map(|r| r.to).collect::<Vec<_>>(), [12]);
    }
}

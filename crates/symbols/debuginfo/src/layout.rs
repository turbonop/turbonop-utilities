//! Type layouts, whatever the debug format: where each part of a class,
//! structure, or union lies, and the bytes (and bits) that hold nothing.
//!
//! The backends give each type's parts: its bases, virtual function and
//! base table pointers, members (bitfields with their bit positions), and
//! virtual bases, where they lie. [`fill`] finds the holes between them;
//! A type with variants (a Rust enum) has them beside its parts, each with
//! its own parts and the discriminant values it is live for; a byte some
//! variant uses is no hole.
//! [`compare`] compares two builds' layouts; [`flat_fields`] flattens one
//! into the fields a disassembly can name.

use crate::{DebugInfo, TypeRef, TypeShape, TypeSpelling};

/// What a part of a layout is.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum PartKind {
    /// A base class.
    Base,
    /// A virtual base class.
    VirtualBase,
    /// The virtual function table pointer.
    VfPtr,
    /// The virtual base table pointer.
    VbPtr,
    /// A data member.
    Member,
    /// What tells which variant is live (see [`VariantPart`]).
    Discriminant,
    /// Bytes between parts that hold nothing.
    Padding,
    /// Bytes after the last part, up to the type's size.
    TailPadding,
    /// Bits of a bitfield's storage no bitfield uses (`bits` says which).
    BitPadding,
}

impl PartKind {
    /// Its name, as reports print it.
    pub fn label(self) -> &'static str {
        match self {
            PartKind::Base => "base",
            PartKind::VirtualBase => "virtual base",
            PartKind::VfPtr => "vfptr",
            PartKind::VbPtr => "vbptr",
            PartKind::Member => "member",
            PartKind::Discriminant => "discriminant",
            PartKind::Padding => "padding",
            PartKind::TailPadding => "tail padding",
            PartKind::BitPadding => "bit padding",
        }
    }

    /// Whether the part holds nothing.
    pub fn is_padding(self) -> bool {
        matches!(
            self,
            PartKind::Padding | PartKind::TailPadding | PartKind::BitPadding
        )
    }
}

/// One part of a layout.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Part {
    /// From the start of the type.
    pub offset: u64,
    /// Its size in bytes.
    pub size: u64,
    /// For a bitfield (or bit padding): its first bit and how many bits.
    pub bits: Option<(u8, u8)>,
    /// What it is.
    pub kind: PartKind,
    /// The member's name (empty for others).
    pub name: String,
    /// The part's type, as C++ (empty for padding).
    pub type_name: String,
    /// The part's type (a base's, a member's, or a bitfield's storage
    /// unit's), or 0 for pointers and padding.
    pub ty: TypeRef,
}

impl Part {
    /// A part of `kind` at `offset`, `size` bytes long (unnamed, untyped).
    pub fn new(offset: u64, size: u64, kind: PartKind) -> Self {
        Self {
            offset,
            size,
            bits: None,
            kind,
            name: String::new(),
            type_name: String::new(),
            ty: TypeRef(0),
        }
    }
}

/// Discriminant values from `first` to `last`, both included; each as its
/// bits, zero-extended from the discriminant's size. (A niche's values can
/// wrap past the largest: `first` is then above `last`.)
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DiscriminantRange {
    /// The first value.
    pub first: u128,
    /// The last value.
    pub last: u128,
}

/// When a variant is the live one.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Selector {
    /// The discriminant is in one of these ranges.
    Values(Vec<DiscriminantRange>),
    /// The discriminant is no other variant's: a niche's variant with data,
    /// whose own field holds the discriminant.
    Otherwise,
    /// Always: no other variant can be.
    Always,
    /// The debug information doesn't say.
    Unrecorded,
}

/// One variant of a [`VariantPart`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Variant {
    /// Its name.
    pub name: String,
    /// When it is live.
    pub selector: Selector,
    /// Whether it can't be: it has a member of a type with no values
    /// (Rust's `!`). (One found not to be may still not be.)
    pub uninhabited: bool,
    /// Its members, by offset (from the start of the whole type). Holes
    /// between them aren't parts: other variants may use them.
    pub parts: Vec<Part>,
}

/// A part of a type that is one of several variants at a time: a Rust
/// enum's, a variant record's.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VariantPart {
    /// Where the value that tells the variants apart lies: a tag of its
    /// own, or a niche (inside a member of the variant that is live
    /// otherwise).
    pub discriminant: Option<Part>,
    /// Whether the discriminant is a signed number.
    pub signed: bool,
    /// The variants, as declared.
    pub variants: Vec<Variant>,
}

impl VariantPart {
    /// The bits of a discriminant, as a mask.
    fn mask(&self) -> u128 {
        match self.discriminant.as_ref().map(|d| d.size) {
            Some(size @ 1..16) => (1 << (size * 8)) - 1,
            _ => u128::MAX,
        }
    }

    /// The variant live when the discriminant's bits are `value` (`None`:
    /// there is none, or it can't be read), if that tells.
    pub fn live(&self, value: Option<u128>) -> Option<&Variant> {
        let whenever = |s: &Selector| self.variants.iter().find(|v| v.selector == *s);
        let Some(value) = value else {
            return whenever(&Selector::Always);
        };
        let mask = self.mask();
        let within = |r: &DiscriminantRange| {
            value.wrapping_sub(r.first) & mask <= r.last.wrapping_sub(r.first) & mask
        };
        self.variants
            .iter()
            .find(|v| matches!(&v.selector, Selector::Values(ranges) if ranges.iter().any(within)))
            .or_else(|| whenever(&Selector::Otherwise))
            .or_else(|| whenever(&Selector::Always))
    }

    /// A discriminant value as text: decimal, but for large unsigned ones
    /// (niches are often the values just past a type's own).
    fn value_text(&self, value: u128) -> String {
        if self.signed {
            let above = self.mask().leading_zeros();
            (((value << above) as i128) >> above).to_string()
        } else if value <= 0xFFFF {
            value.to_string()
        } else {
            format!("{value:#x}")
        }
    }

    /// When a variant with `selector` is live, as reports print it: its
    /// discriminants (`3`, `1..=4, 7`), `otherwise`, or `always`; `None` if
    /// the debug information doesn't say.
    pub fn selector_text(&self, selector: &Selector) -> Option<String> {
        match selector {
            Selector::Values(ranges) => Some(
                ranges
                    .iter()
                    .map(|r| {
                        let first = self.value_text(r.first);
                        if r.first == r.last {
                            first
                        } else {
                            format!("{first}..={}", self.value_text(r.last))
                        }
                    })
                    .collect::<Vec<_>>()
                    .join(", "),
            ),
            Selector::Otherwise => Some("otherwise".into()),
            Selector::Always => Some("always".into()),
            Selector::Unrecorded => None,
        }
    }
}

/// A type's layout.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Layout {
    /// The type.
    pub ty: TypeRef,
    /// Its qualified name.
    pub name: String,
    /// Its name as the debug information spells it, if that isn't `name`:
    /// rustc spells `&str` as `ref$<str$>` in a PDB.
    pub recorded: Option<String>,
    /// Whose spelling its name and its parts' types' are in.
    pub spelling: TypeSpelling,
    /// What tells it from others of its name across builds: its unique
    /// (decorated) name if the format has one, else its qualified name.
    pub key: String,
    /// Whether some part's size is unknown (a member of a type with no
    /// definition here): its padding is then not known either.
    pub incomplete: bool,
    /// Whether where its members are is recorded. (A .NET type's are where
    /// the runtime puts them, unless its layout is explicit: its parts are
    /// then in the order declared, their offsets 0.)
    pub placed: bool,
    /// Whether its size is recorded. (Else it is at least `size`.)
    pub sized: bool,
    /// Its size in bytes.
    pub size: u64,
    /// Whether it is a union.
    pub union: bool,
    /// The parts always there (whichever variant is live), and the holes,
    /// by offset (and bit).
    pub parts: Vec<Part>,
    /// What depends on which variant is live (a Rust enum has one of
    /// these; most types, none).
    pub variant_parts: Vec<VariantPart>,
    /// Bytes of padding (between parts and at the end).
    pub padding: u64,
    /// Bits of bitfield storage unused.
    pub bit_padding: u64,
}

impl Layout {
    /// Its name as the debug information (and so its symbols' names) spells
    /// it.
    pub fn recorded_name(&self) -> &str {
        self.recorded.as_deref().unwrap_or(&self.name)
    }

    /// The bytes that hold nothing, counting unused bits in whole bytes
    /// (rounded down); none known if the layout is incomplete.
    pub fn waste(&self) -> u64 {
        if self.incomplete {
            0
        } else {
            self.padding + self.bit_padding / 8
        }
    }

    /// Whether `other` is laid out as this is: the same parts (and
    /// variants) in the same places; and if `typed`, of the same types.
    /// (Not by their type references, which are each file's own. Layouts
    /// may not name their parts' types: see [`DebugInfo::layouts`].)
    pub fn is_like(&self, other: &Layout, typed: bool) -> bool {
        let same_parts = |a: &[Part], b: &[Part]| {
            a.len() == b.len()
                && a.iter().zip(b).all(|(x, y)| {
                    (x.offset, x.size, x.bits, x.kind, &x.name)
                        == (y.offset, y.size, y.bits, y.kind, &y.name)
                        && (!typed || x.type_name == y.type_name)
                })
        };
        let same_variants = |a: &VariantPart, b: &VariantPart| {
            same_parts(a.discriminant.as_slice(), b.discriminant.as_slice())
                && a.variants.len() == b.variants.len()
                && a.variants.iter().zip(&b.variants).all(|(x, y)| {
                    x.name == y.name && x.selector == y.selector && same_parts(&x.parts, &y.parts)
                })
        };
        (self.size, self.union) == (other.size, other.union)
            && same_parts(&self.parts, &other.parts)
            && self.variant_parts.len() == other.variant_parts.len()
            && self
                .variant_parts
                .iter()
                .zip(&other.variant_parts)
                .all(|(x, y)| same_variants(x, y))
    }

    /// This layout (as [`fill`] made it, from the parts always there) with
    /// `variant_parts`: what a discriminant or any variant's part covers is
    /// padding no more.
    #[must_use]
    pub fn with_variant_parts(mut self, variant_parts: Vec<VariantPart>) -> Self {
        // The bytes used, as ranges in order that neither overlap nor touch.
        let mut covered: Vec<(u64, u64)> = variant_parts
            .iter()
            .flat_map(|v| {
                let members = v.variants.iter().flat_map(|v| &v.parts);
                v.discriminant.iter().chain(members)
            })
            .filter(|p| p.size > 0)
            .map(|p| (p.offset, p.offset.saturating_add(p.size)))
            .collect();
        covered.sort_unstable();
        covered.dedup_by(|next, last| {
            let joined = next.0 <= last.1;
            if joined {
                last.1 = last.1.max(next.1);
            }
            joined
        });
        let filled = std::mem::take(&mut self.parts);
        self.parts.reserve(filled.len());
        self.padding = 0;
        for hole in filled {
            if !matches!(hole.kind, PartKind::Padding | PartKind::TailPadding) {
                self.parts.push(hole);
                continue;
            }
            let end = hole.offset.saturating_add(hole.size);
            let mut at = hole.offset;
            let first = covered.partition_point(|c| c.1 <= at);
            for &(from, to) in covered[first..].iter().take_while(|c| c.0 < end) {
                if from > at {
                    self.padding += from - at;
                    self.parts.push(Part::new(at, from - at, PartKind::Padding));
                }
                at = to;
            }
            if at < end {
                self.padding += end - at;
                self.parts.push(Part::new(at, end - at, hole.kind));
            }
        }
        self.variant_parts = variant_parts;
        self
    }
}

/// Whether a type's name is one every anonymous type shares (and so can't
/// be told apart across builds): PDB's `<unnamed-tag>` (and other `<...>`
/// names, but for the vtables of a Rust type, `<T as Trait>::{vtable}`),
/// DWARF's `(anonymous struct)` and the like.
pub fn is_anonymous(name: &str) -> bool {
    let vtable = name.contains(" as ") && name.ends_with('}');
    (name.starts_with('<') && !vtable)
        || name.starts_with("(anonymous")
        || name.contains("::(anonymous")
}

/// A layout of `size` bytes from its `parts` (sorted by offset and bit),
/// with the holes between them, and after them, as padding parts.
pub fn fill(name: String, size: u64, union: bool, parts: Vec<Part>) -> Layout {
    let mut out = Vec::with_capacity(parts.len() * 2);
    let (mut padding, mut bit_padding) = (0u64, 0u64);
    let layout = |parts, padding, bit_padding| Layout {
        ty: TypeRef(0),
        name,
        recorded: None,
        spelling: TypeSpelling::Cpp,
        key: String::new(),
        incomplete: false,
        placed: true,
        sized: true,
        size,
        union,
        parts,
        variant_parts: Vec::new(),
        padding,
        bit_padding,
    };
    if union {
        let used = parts.iter().map(|p| p.size).max().unwrap_or(0);
        out.extend(parts);
        if size > used {
            padding += size - used;
            out.push(Part::new(used, size - used, PartKind::TailPadding));
        }
        return layout(out, padding, bit_padding);
    }
    let mut cursor = 0u64;
    let mut i = 0;
    while i < parts.len() {
        let p = &parts[i];
        if p.offset > cursor {
            padding += p.offset - cursor;
            out.push(Part::new(cursor, p.offset - cursor, PartKind::Padding));
        }
        if p.bits.is_some() {
            // A storage unit of bitfields: those at this offset.
            let unit = p.size;
            let start = i;
            while i < parts.len() && parts[i].offset == p.offset && parts[i].bits.is_some() {
                i += 1;
            }
            let group = &parts[start..i];
            out.extend(group.iter().cloned());
            let used: u64 = group
                .iter()
                .map(|g| u64::from(g.bits.map_or(0, |b| b.1)))
                .sum();
            let total = unit.saturating_mul(8);
            if total > used {
                let first = group
                    .iter()
                    .map(|g| g.bits.map_or(0, |b| b.0.saturating_add(b.1)))
                    .max()
                    .unwrap_or(0);
                bit_padding += total - used;
                let mut b = Part::new(p.offset, unit, PartKind::BitPadding);
                b.bits = Some((first, u8::try_from(total - used).unwrap_or(u8::MAX)));
                out.push(b);
            }
            cursor = cursor.max(p.offset.saturating_add(unit));
            continue;
        }
        cursor = cursor.max(p.offset.saturating_add(p.size));
        out.push(p.clone());
        i += 1;
    }
    if size > cursor {
        padding += size - cursor;
        out.push(Part::new(cursor, size - cursor, PartKind::TailPadding));
    }
    layout(out, padding, bit_padding)
}

/// A field of a flattened structure: its name (`a.b` for a member's
/// member), its offset from the start of the whole, and its size.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FlatField {
    /// Its name (`a.b` for a member's member).
    pub name: String,
    /// From the start of the whole.
    pub offset: u64,
    /// Its size in bytes.
    pub size: u64,
}

/// How deep [`flat_fields`] goes, and how many fields it gives at most.
const FLAT_DEPTH: u32 = 3;
const FLAT_MAX: usize = 4096;

/// The fields of the structure `ty`, flattened: its members (and their
/// members, as `a.b`, three levels down), its bases' members as its own,
/// and its vfptr and vbptr; each at its offset from the start of the
/// whole. Bounded: at most 4,096 fields.
pub fn flat_fields(debug: &DebugInfo<'_>, ty: TypeRef) -> Vec<FlatField> {
    let mut out = Vec::new();
    flatten(debug, ty, "", 0, 0, &mut out);
    out
}

fn flatten(
    debug: &DebugInfo<'_>,
    ty: TypeRef,
    prefix: &str,
    at: u64,
    depth: u32,
    out: &mut Vec<FlatField>,
) {
    if depth > FLAT_DEPTH || out.len() > FLAT_MAX {
        return;
    }
    let Some(l) = debug.layout(ty) else {
        return;
    };
    for p in &l.parts {
        let offset = at.saturating_add(p.offset);
        match p.kind {
            PartKind::Base | PartKind::VirtualBase => {
                flatten(debug, p.ty, prefix, offset, depth + 1, out);
            }
            PartKind::VfPtr | PartKind::VbPtr | PartKind::Member => {
                let name = if p.kind == PartKind::Member {
                    format!("{prefix}{}", p.name)
                } else {
                    format!("{prefix}{}", p.kind.label())
                };
                out.push(FlatField {
                    name: name.clone(),
                    offset,
                    size: p.size,
                });
                if p.kind == PartKind::Member && p.bits.is_none() {
                    flatten(debug, p.ty, &format!("{name}."), offset, depth + 1, out);
                }
            }
            _ => {}
        }
    }
    // What tells the variants apart, and each variant's fields, by its name
    // (`Some.__0`).
    for part in &l.variant_parts {
        for (variant, p) in
            part.discriminant
                .iter()
                .map(|p| (None, p))
                .chain(part.variants.iter().flat_map(|v| {
                    let name = Some(v.name.as_str());
                    v.parts.iter().map(move |p| (name, p))
                }))
        {
            if out.len() > FLAT_MAX {
                return;
            }
            let offset = at.saturating_add(p.offset);
            let name = match variant {
                None => format!("{prefix}{}", p.kind.label()),
                Some(v) => format!("{prefix}{v}.{}", p.name),
            };
            out.push(FlatField {
                name: name.clone(),
                offset,
                size: p.size,
            });
            if variant.is_some() && p.bits.is_none() {
                flatten(debug, p.ty, &format!("{name}."), offset, depth + 1, out);
            }
        }
    }
}

/// What the pointer (or reference: one is a pointer in memory) type `ty`
/// points to, through qualifiers. Pointers to members hold offsets, not
/// addresses: they point to nothing.
pub fn pointer_target(debug: &DebugInfo<'_>, ty: TypeRef) -> Option<TypeRef> {
    use crate::PointerKind;
    let mut at = ty;
    for _ in 0..4 {
        match debug.type_shape(at) {
            TypeShape::Modified { base, .. } => at = base,
            TypeShape::Pointer { target, kind, .. } if kind != PointerKind::Member => {
                return Some(target);
            }
            _ => return None,
        }
    }
    None
}

/// Two builds' layouts compared, by key (or name: see [`compare`]): those whose layout changed
/// (largest change in size first), and those added and removed.
#[derive(Clone, Debug, Default)]
pub struct LayoutDiff<'a> {
    /// (old, new).
    pub changed: Vec<(&'a Layout, &'a Layout)>,
    /// Layouts only the new build has.
    pub added: Vec<&'a Layout>,
    /// Layouts only the old build has.
    pub removed: Vec<&'a Layout>,
}

/// Compares two builds' layouts, `same` saying which pairs didn't change
/// (as [`Layout::is_like`] does). Anonymous types (see [`is_anonymous`])
/// can't be told apart across builds, and are left out. A type whose key no
/// layout of the other build has is that build's of its name, if each has
/// one such: a key can hold what isn't the type's name (rustc's in a PDB, a
/// hash of its members; one in an anonymous namespace, its file's).
pub fn compare<'a>(
    old: &'a [Layout],
    new: &'a [Layout],
    same: impl Fn(&Layout, &Layout) -> bool + Sync,
) -> LayoutDiff<'a> {
    use turbonop_hash::Map as HashMap;
    let named = |l: &&Layout| !is_anonymous(&l.name);
    let by_key = |v: &'a [Layout]| -> HashMap<&'a str, &'a Layout> {
        v.iter()
            .filter(named)
            .map(|l| (l.key.as_str(), l))
            .collect()
    };
    let (olds, news) = (by_key(old), by_key(new));
    let mut pairs: Vec<(&Layout, &Layout)> = new
        .iter()
        .filter(named)
        .filter_map(|n| olds.get(n.key.as_str()).map(|o| (*o, n)))
        .collect();
    let mut added: Vec<&Layout> = new
        .iter()
        .filter(named)
        .filter(|n| !olds.contains_key(n.key.as_str()))
        .collect();
    let mut removed: Vec<&Layout> = old
        .iter()
        .filter(named)
        .filter(|o| !news.contains_key(o.key.as_str()))
        .collect();
    let by_name = |all: &[&'a Layout]| {
        let mut one: HashMap<&'a str, Option<&'a Layout>> = HashMap::default();
        for &l in all {
            one.entry(l.name.as_str())
                .and_modify(|l| *l = None)
                .or_insert(Some(l));
        }
        one
    };
    let (gone, come) = (by_name(&removed), by_name(&added));
    let pair = |name: &str| Some((*gone.get(name)?)?).zip(*come.get(name)?);
    pairs.extend(added.iter().filter_map(|n| pair(&n.name)));
    added.retain(|n| pair(&n.name).is_none());
    removed.retain(|o| pair(&o.name).is_none());
    let kept = turbonop_par::map(&pairs, 256, |(o, n)| same(o, n));
    let mut changed: Vec<(&Layout, &Layout)> = pairs
        .into_iter()
        .zip(kept)
        .filter_map(|(pair, same)| (!same).then_some(pair))
        .collect();
    changed.sort_by(|a, b| {
        let d = |(o, n): &(&Layout, &Layout)| i128::from(n.size) - i128::from(o.size);
        d(b).abs()
            .cmp(&d(a).abs())
            .then_with(|| a.1.name.cmp(&b.1.name))
    });
    LayoutDiff {
        changed,
        added,
        removed,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn member(offset: u64, size: u64, name: &str) -> Part {
        let mut p = Part::new(offset, size, PartKind::Member);
        p.name = name.into();
        p
    }

    fn bits(offset: u64, unit: u64, first: u8, len: u8, name: &str) -> Part {
        let mut p = member(offset, unit, name);
        p.bits = Some((first, len));
        p
    }

    #[test]
    fn holes_between_and_after() {
        // char a; int b; char c: a@0, 3 padding, b@4, c@8, 3 tail.
        let l = fill(
            "Padded".into(),
            12,
            false,
            vec![member(0, 1, "a"), member(4, 4, "b"), member(8, 1, "c")],
        );
        let kinds: Vec<(u64, u64, PartKind)> =
            l.parts.iter().map(|p| (p.offset, p.size, p.kind)).collect();
        assert_eq!(
            kinds,
            [
                (0, 1, PartKind::Member),
                (1, 3, PartKind::Padding),
                (4, 4, PartKind::Member),
                (8, 1, PartKind::Member),
                (9, 3, PartKind::TailPadding),
            ]
        );
        assert_eq!((l.padding, l.waste()), (6, 6));
    }

    #[test]
    fn bitfields_share_their_storage() {
        // unsigned a:3, b:5 (24 bits unused); int c@4.
        let l = fill(
            "Bits".into(),
            8,
            false,
            vec![
                bits(0, 4, 0, 3, "a"),
                bits(0, 4, 3, 5, "b"),
                member(4, 4, "c"),
            ],
        );
        let pad = l
            .parts
            .iter()
            .find(|p| p.kind == PartKind::BitPadding)
            .unwrap();
        assert_eq!((pad.offset, pad.size, pad.bits), (0, 4, Some((8, 24))));
        assert_eq!((l.padding, l.bit_padding, l.waste()), (0, 24, 3));
    }

    #[test]
    fn unions_and_incomplete_layouts() {
        let l = fill(
            "U".into(),
            8,
            true,
            vec![member(0, 1, "c"), member(0, 4, "i")],
        );
        assert_eq!(l.padding, 4);
        assert_eq!(l.parts.last().unwrap().kind, PartKind::TailPadding);
        let mut l = fill("I".into(), 8, false, vec![member(0, 0, "x")]);
        l.incomplete = true;
        assert_eq!(l.waste(), 0);
        // Hostile: offsets and sizes at the limits don't overflow.
        let l = fill(
            "H".into(),
            u64::MAX,
            false,
            vec![
                member(u64::MAX - 1, u64::MAX, "x"),
                bits(5, u64::MAX, 250, 250, "y"),
            ],
        );
        assert!(!l.parts.is_empty());
    }

    fn variant(name: &str, selector: Selector, parts: Vec<Part>) -> Variant {
        Variant {
            name: name.into(),
            selector,
            uninhabited: false,
            parts,
        }
    }

    fn values(first: u128, last: u128) -> Selector {
        Selector::Values(vec![DiscriminantRange { first, last }])
    }

    #[test]
    fn bytes_no_variant_uses_are_padding() {
        // A tag at 0; a byte at 1; two u32s at 4 and 12: 2..4, 8..12, and
        // 16..20 hold nothing.
        let part = VariantPart {
            discriminant: Some(Part::new(0, 1, PartKind::Discriminant)),
            signed: false,
            variants: vec![
                variant("A", values(0, 0), vec![]),
                variant("B", values(1, 1), vec![member(1, 1, "b")]),
                variant(
                    "C",
                    values(2, 2),
                    vec![member(4, 4, "c"), member(12, 4, "d")],
                ),
            ],
        };
        let l = fill("E".into(), 20, false, vec![]).with_variant_parts(vec![part.clone()]);
        let holes: Vec<_> = l.parts.iter().map(|p| (p.offset, p.size, p.kind)).collect();
        assert_eq!(
            holes,
            [
                (2, 2, PartKind::Padding),
                (8, 4, PartKind::Padding),
                (16, 4, PartKind::TailPadding),
            ]
        );
        assert_eq!((l.padding, l.waste()), (10, 10));
        // Beside parts always there, and with offsets at the limits.
        let mut far = part;
        far.variants[1].parts[0].offset = u64::MAX;
        far.variants[2].parts[1].size = u64::MAX;
        let l = fill("F".into(), 20, false, vec![member(9, 1, "x")]).with_variant_parts(vec![far]);
        let holes: Vec<_> = l.parts.iter().map(|p| (p.offset, p.size)).collect();
        assert_eq!(holes, [(1, 3), (8, 1), (9, 1), (10, 2)]);
        assert_eq!(l.padding, 6);
    }

    #[test]
    fn the_live_variant() {
        let mut part = VariantPart {
            discriminant: Some(Part::new(0, 1, PartKind::Discriminant)),
            signed: false,
            variants: vec![
                variant("Data", Selector::Otherwise, vec![]),
                variant("Low", values(3, 4), vec![]),
                // (A niche that wraps.)
                variant("Wrapped", values(0xFE, 1), vec![]),
            ],
        };
        let live = |p: &VariantPart, v| p.live(v).map(|v| v.name.clone());
        for (value, want) in [
            (0xFE, "Wrapped"),
            (0xFF, "Wrapped"),
            (0, "Wrapped"),
            (1, "Wrapped"),
            (2, "Data"),
            (3, "Low"),
            (4, "Low"),
            (5, "Data"),
        ] {
            assert_eq!(live(&part, Some(value)).as_deref(), Some(want), "{value}");
        }
        assert_eq!(live(&part, None), None);
        let text = |p: &VariantPart, i: usize| p.selector_text(&p.variants[i].selector);
        assert_eq!(text(&part, 0).as_deref(), Some("otherwise"));
        assert_eq!(text(&part, 1).as_deref(), Some("3..=4"));
        part.signed = true;
        assert_eq!(text(&part, 2).as_deref(), Some("-2..=1"));
        // One variant, with nothing to tell it by; and one that can't be told.
        part.variants = vec![variant("Only", Selector::Always, vec![])];
        assert_eq!(live(&part, None).as_deref(), Some("Only"));
        assert_eq!(text(&part, 0).as_deref(), Some("always"));
        part.variants = vec![variant("Any", Selector::Unrecorded, vec![])];
        assert_eq!(live(&part, None), None);
        assert_eq!(live(&part, Some(0)), None);
        assert_eq!(text(&part, 0), None);
    }

    #[test]
    fn anonymous_names() {
        for n in [
            "<unnamed-tag>",
            "<lambda_1>",
            "(anonymous struct)",
            "ns::(anonymous union)",
        ] {
            assert!(is_anonymous(n), "{n}");
        }
        for n in [
            "Padded",
            "std::vector<int>",
            "ns::A",
            "<&u32 as core::fmt::Debug>::{vtable_type}",
        ] {
            assert!(!is_anonymous(n), "{n}");
        }
    }

    #[test]
    fn layouts_compared_by_key() {
        let l = |name: &str, size| {
            let mut l = fill(name.into(), size, false, vec![member(0, size, "x")]);
            l.key = name.into();
            l
        };
        let old = [l("A", 4), l("B", 8), l("Gone", 1), l("<unnamed-tag>", 4)];
        let new = [l("A", 4), l("B", 16), l("New", 2), l("<unnamed-tag>", 8)];
        let like = |o: &Layout, n: &Layout| o.is_like(n, true);
        let changed = |old: &[Layout], new: &[Layout]| compare(old, new, like).changed.len();
        let d = compare(&old, &new, like);
        // (The same but for a discriminant's value: changed.)
        let with = |value| {
            let part = VariantPart {
                discriminant: None,
                signed: false,
                variants: vec![variant("V", values(value, value), vec![])],
            };
            [l("E", 4).with_variant_parts(vec![part])]
        };
        assert_eq!(changed(&with(1), &with(1)), 0);
        assert_eq!(changed(&with(1), &with(2)), 1);
        // (Another key, and the same name: the same type, if just one has it.)
        let keyed = |key: &str, size| {
            let mut l = l("K", size);
            l.key = key.into();
            l
        };
        let renamed = [keyed("2", 8)];
        let before = [keyed("1", 4)];
        let one = compare(&before, &renamed, like);
        assert_eq!((one.changed.len(), one.added.len()), (1, 0));
        let old = [keyed("1", 4), keyed("3", 4)];
        let two = compare(&old, &renamed, like);
        assert_eq!(
            (two.changed.len(), two.added.len(), two.removed.len()),
            (0, 1, 2)
        );
        // (So a union that was a structure, and a member of another type, if
        // types are looked at.)
        let mut other = l("E", 4);
        other.union = true;
        assert_eq!(changed(&[l("E", 4)], &[other]), 1);
        let mut other = l("E", 4);
        other.parts[0].type_name = "float".into();
        assert!(l("E", 4).is_like(&other, false));
        assert_eq!(changed(&[l("E", 4)], &[other]), 1);
        assert_eq!(d.changed.len(), 1);
        assert_eq!((d.changed[0].0.size, d.changed[0].1.size), (8, 16));
        assert_eq!(
            d.added.iter().map(|l| l.name.as_str()).collect::<Vec<_>>(),
            ["New"]
        );
        assert_eq!(
            d.removed
                .iter()
                .map(|l| l.name.as_str())
                .collect::<Vec<_>>(),
            ["Gone"]
        );
    }
}

//! Type layouts' parts: where each part of a class, structure, or union
//! lies, as its records say (the holes between them, and comparisons, are
//! format-independent: `turbonop_debuginfo::layout`).
//!
//! From a type's field list: its base classes, its virtual function table
//! pointer, its members (bitfields with their bit positions), and its
//! virtual base table pointer and virtual bases. A
//! virtual base's offset isn't in the type records (it's found at run time
//! through the vbtable); MSVC places virtual bases after the rest of the
//! object, aligned, in order, so they are laid out there. An empty base takes no space (the empty base
//! optimization).

use turbonop_core::Reader;

use crate::types::{Field, TypeFormatter, leaf, simple};
use crate::types::{TypeIndex, TypeSource};

/// What a part of a layout is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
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
}

impl PartKind {
    /// What the part is, in words.
    pub fn label(self) -> &'static str {
        match self {
            PartKind::Base => "base",
            PartKind::VirtualBase => "virtual base",
            PartKind::VfPtr => "vfptr",
            PartKind::VbPtr => "vbptr",
            PartKind::Member => "member",
        }
    }
}

/// One part of a layout.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Part {
    /// Its offset in the type, in bytes.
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
    /// unit's), or 0 for pointers.
    pub ty: TypeIndex,
}

/// A type's layout: its parts.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Layout {
    /// Its record.
    pub ti: TypeIndex,
    /// Its name.
    pub name: String,
    /// What tells it from others of its name: its unique (decorated) name,
    /// if it has one (anonymous types all share the name `<unnamed-tag>`).
    pub key: String,
    /// Whether some part's size is unknown (a member of a type with no
    /// definition here): its padding is then not known either.
    pub incomplete: bool,
    /// Its size in bytes, as its record says.
    pub size: u64,
    /// Whether rustc described it.
    pub rust: bool,
    /// Whether it is a union (its parts overlap).
    pub union: bool,
    /// By offset (and bit).
    pub parts: Vec<Part>,
}

/// Rust's type of no values, which type records can't name: a member of it
/// has no type, and this type name.
pub const RUST_NEVER: &str = "!";

/// How deep base classes may nest before a layout gives up (hostile input
/// can make a type its own base).
const MAX_DEPTH: u32 = 64;

/// The layout of the class, structure, or union `ti` (resolving a forward
/// reference to its definition), or `None` if it isn't one or has no
/// definition.
pub fn layout(types: &dyn TypeSource, ti: TypeIndex) -> Option<Layout> {
    build(types, ti, true, &mut Cache::default())
}

/// [`layout`], without the parts' type names (as [`all`] gives them).
pub fn layout_unnamed(types: &dyn TypeSource, ti: TypeIndex) -> Option<Layout> {
    build(types, ti, false, &mut Cache::default())
}

/// Types' sizes and whether they are empty, as found: a type stream's
/// layouts ask about the same types again and again, and each answer
/// looks up a definition by name.
#[derive(Default)]
struct Cache {
    sizes: turbonop_hash::Map<u32, Option<u64>>,
    empty: turbonop_hash::Map<u32, bool>,
}

impl Cache {
    fn size(&mut self, formatter: &TypeFormatter<'_>, ti: TypeIndex) -> Option<u64> {
        *self
            .sizes
            .entry(ti.0)
            .or_insert_with(|| formatter.size_of(ti))
    }

    fn empty(&mut self, types: &dyn TypeSource, ti: TypeIndex) -> bool {
        is_empty(types, ti, 0, &mut self.empty)
    }
}

/// A class or union's parts, being gathered from its fields.
struct Builder<'t, 'c> {
    types: &'t dyn TypeSource,
    /// Whether to format the parts' type names.
    names: bool,
    cache: &'c mut Cache,
    /// Whether it is a Rust type.
    rust: bool,
    incomplete: bool,
    parts: Vec<Part>,
}

/// [`layout`], with the parts' type names only if `names` (formatting them
/// is most of the work, and a list of types needs none).
fn build(types: &dyn TypeSource, ti: TypeIndex, names: bool, cache: &mut Cache) -> Option<Layout> {
    let ti = types.resolve_forward(ti);
    let rec = types.record(ti)?;
    if !leaf::is_class(rec.kind) && !leaf::is_union(rec.kind) {
        return None;
    }
    let udt = rec.udt()?;
    if udt.is_forward_ref() {
        return None;
    }
    let mut builder = Builder {
        types,
        names,
        cache,
        rust: udt.is_rust(),
        incomplete: false,
        parts: Vec::new(),
    };
    let mut vbases = Vec::new();
    let mut vbptr: Option<u64> = None;
    for field in fields(types, udt.field_list) {
        match field {
            Field::BaseClass { ty, offset, .. } => builder.base(ty, offset),
            Field::VirtualBaseClass {
                ty, vbptr_offset, ..
            } => {
                vbptr.get_or_insert(vbptr_offset);
                vbases.push(ty);
            }
            Field::VFuncTab { ty } => builder.vfptr(ty),
            Field::Member {
                ty, offset, name, ..
            } => builder.member(ty, offset, name),
            _ => {}
        }
    }
    let pointer = pointer_size(types, udt.field_list).unwrap_or(8);
    if let Some(at) = vbptr {
        builder.vbptr(at, pointer);
    }
    if !vbases.is_empty() {
        builder.virtual_bases(&vbases, pointer);
    }
    let Builder {
        incomplete,
        mut parts,
        rust,
        ..
    } = builder;
    parts.sort_by_key(|p| (p.offset, p.bits.map_or(0, |b| b.0)));
    Some(Layout {
        ti,
        name: udt_name(udt.name),
        key: udt_name(udt.unique_name.unwrap_or(udt.name)),
        incomplete,
        size: udt.size,
        rust,
        union: leaf::is_union(rec.kind),
        parts,
    })
}

impl Builder<'_, '_> {
    fn type_name(&self, ti: TypeIndex) -> String {
        if self.names {
            TypeFormatter { types: self.types }.name(ti)
        } else {
            String::new()
        }
    }

    fn size(&mut self, ti: TypeIndex) -> Option<u64> {
        self.cache.size(&TypeFormatter { types: self.types }, ti)
    }

    /// Adds a base class.
    fn base(&mut self, ty: TypeIndex, offset: u64) {
        let size = if self.cache.empty(self.types, ty) {
            0
        } else {
            self.size(ty).unwrap_or_else(|| {
                self.incomplete = true;
                0
            })
        };
        self.parts.push(typed(
            part(
                offset,
                size,
                None,
                PartKind::Base,
                String::new(),
                self.type_name(ty),
            ),
            ty,
        ));
    }

    /// Adds the class's own pointer to a table of virtual functions.
    fn vfptr(&mut self, ty: TypeIndex) {
        let size = self.size(ty).filter(|&s| s > 0).unwrap_or(8);
        // A base's vfptr is the class's own: only one at offset 0.
        if !self
            .parts
            .iter()
            .any(|p| p.offset == 0 && p.kind == PartKind::Base && p.size > 0)
        {
            self.parts.push(part(
                0,
                size,
                None,
                PartKind::VfPtr,
                String::new(),
                String::new(),
            ));
        }
    }

    /// Adds a member, or a bit field.
    fn member(&mut self, ty: TypeIndex, offset: u64, name: &[u8]) {
        let name = String::from_utf8_lossy(name).into_owned();
        match bitfield(self.types, ty) {
            Some((base, len, pos)) => {
                let size = self.size(base).unwrap_or(0);
                self.parts.push(typed(
                    part(
                        offset,
                        size,
                        Some((pos, len)),
                        PartKind::Member,
                        name,
                        self.type_name(base),
                    ),
                    base,
                ));
            }
            // (Rust's `!`, which has no values and takes no room.)
            None if ty.0 == simple::T_NOTYPE && self.rust => {
                self.parts.push(part(
                    offset,
                    0,
                    None,
                    PartKind::Member,
                    name,
                    RUST_NEVER.into(),
                ));
            }
            None => {
                let size = self.size(ty).unwrap_or_else(|| {
                    self.incomplete = true;
                    0
                });
                self.parts.push(typed(
                    part(
                        offset,
                        size,
                        None,
                        PartKind::Member,
                        name,
                        self.type_name(ty),
                    ),
                    ty,
                ));
            }
        }
    }

    /// Adds the pointer to the virtual bases' table, unless a part (a
    /// base's) has it already.
    fn vbptr(&mut self, at: u64, pointer: u64) {
        if !self
            .parts
            .iter()
            .any(|p| p.offset <= at && at < p.offset.saturating_add(p.size))
        {
            self.parts.push(part(
                at,
                pointer,
                None,
                PartKind::VbPtr,
                String::new(),
                String::new(),
            ));
        }
    }

    /// Adds the virtual bases, after the rest (rounded up to the vbptr's
    /// alignment), in order, each at its own alignment.
    fn virtual_bases(&mut self, vbases: &[TypeIndex], pointer: u64) {
        // (Offsets and sizes are the type records': a hostile one can be
        // near 2^64, past any alignment. Then the virtual bases are left
        // out.)
        let end = self
            .parts
            .iter()
            .map(|p| p.offset.saturating_add(p.size))
            .max()
            .unwrap_or(0);
        let mut at = end.checked_next_multiple_of(pointer).unwrap_or(u64::MAX);
        for &b in vbases {
            let size = self.size(b).unwrap_or(0);
            let Some(align) = size.clamp(1, pointer).checked_next_power_of_two() else {
                break;
            };
            let Some(next) = at.checked_next_multiple_of(align.min(pointer)) else {
                break;
            };
            at = next;
            self.parts.push(typed(
                part(
                    at,
                    size,
                    None,
                    PartKind::VirtualBase,
                    String::new(),
                    self.type_name(b),
                ),
                b,
            ));
            at = at.saturating_add(size);
        }
    }
}

fn udt_name(name: &[u8]) -> String {
    String::from_utf8_lossy(name).into_owned()
}

fn part(
    offset: u64,
    size: u64,
    bits: Option<(u8, u8)>,
    kind: PartKind,
    name: String,
    type_name: String,
) -> Part {
    Part {
        offset,
        size,
        bits,
        kind,
        name,
        type_name,
        ty: TypeIndex(0),
    }
}

fn typed(mut p: Part, ty: TypeIndex) -> Part {
    p.ty = ty;
    p
}

/// The most field lists chained by `LF_INDEX` that are followed (a hostile
/// chain could otherwise loop).
const MAX_FIELD_LISTS: u32 = 1024;

/// The fields of a field list and the lists it continues in.
fn fields<'a>(types: &'a dyn TypeSource, list: TypeIndex) -> Vec<Field<'a>> {
    let mut out = Vec::new();
    let mut next = Some(list);
    let mut seen = 0;
    while let Some(ti) = next.take() {
        seen += 1;
        if seen > MAX_FIELD_LISTS {
            break;
        }
        let Some(rec) = types.record(ti) else { break };
        for field in rec.fields() {
            match field {
                Field::Index { ty } => next = Some(ty),
                f => out.push(f),
            }
        }
    }
    out
}

/// Whether `ti` is a class with no data: no members, no vfptr, no virtual
/// bases, and only empty bases. Each class's answer is kept in `known`: a
/// hostile hierarchy whose classes share bases (each with two bases that
/// are both the next) would otherwise take time exponential in its depth.
/// (A class is taken as not empty while its own bases are being looked at,
/// which ends a cycle.)
fn is_empty(
    types: &dyn TypeSource,
    ti: TypeIndex,
    depth: u32,
    known: &mut turbonop_hash::Map<u32, bool>,
) -> bool {
    if let Some(&e) = known.get(&ti.0) {
        return e;
    }
    if depth > MAX_DEPTH {
        return false;
    }
    known.insert(ti.0, false);
    let e = is_empty_uncached(types, ti, depth, known);
    known.insert(ti.0, e);
    e
}

fn is_empty_uncached(
    types: &dyn TypeSource,
    ti: TypeIndex,
    depth: u32,
    known: &mut turbonop_hash::Map<u32, bool>,
) -> bool {
    let ti = types.resolve_forward(ti);
    let Some(udt) = types.record(ti).and_then(|r| r.udt()) else {
        return false;
    };
    if udt.is_forward_ref() {
        return false;
    }
    fields(types, udt.field_list).iter().all(|f| match f {
        Field::BaseClass { ty, .. } => is_empty(types, *ty, depth + 1, known),
        Field::Member { .. } | Field::VFuncTab { .. } | Field::VirtualBaseClass { .. } => false,
        _ => true,
    })
}

/// If `ti` is a bitfield: its underlying type, length, and position.
fn bitfield(types: &dyn TypeSource, ti: TypeIndex) -> Option<(TypeIndex, u8, u8)> {
    if ti.is_simple() {
        return None;
    }
    let rec = types.record(ti)?;
    if rec.kind != leaf::LF_BITFIELD {
        return None;
    }
    let mut r = Reader::new(rec.data);
    let base = TypeIndex(r.u32_le().ok()?);
    Some((base, r.u8().ok()?, r.u8().ok()?))
}

/// The size of a pointer in this type stream: from a vfptr's type in the
/// field list, if there is one.
fn pointer_size(types: &dyn TypeSource, list: TypeIndex) -> Option<u64> {
    let formatter = TypeFormatter { types };
    fields(types, list).iter().find_map(|field| match field {
        Field::VFuncTab { ty } => formatter.size_of(*ty).filter(|&s| s > 0),
        _ => None,
    })
}

/// Every defined class, structure, and union of `types` (one per unique
/// name), with its layout, without the parts' type names (see
/// [`layout`] for one with them).
pub fn all(types: &(dyn TypeSource + Sync)) -> Vec<Layout> {
    let mut seen = turbonop_hash::Set::default();
    let mut wanted = Vec::new();
    // Every record's offset, once: lookups by index then cost nothing.
    for (ti, rec) in types.records() {
        if !leaf::is_class(rec.kind) && !leaf::is_union(rec.kind) {
            continue;
        }
        let Some(udt) = rec.udt() else { continue };
        if udt.is_forward_ref() || !seen.insert(udt.unique_name.unwrap_or(udt.name)) {
            continue;
        }
        wanted.push(ti);
    }
    // Laid out on every core, each with its own cache.
    turbonop_par::map_chunks(&wanted, 256, |part| {
        let mut cache = Cache::default();
        part.iter()
            .filter_map(|&ti| build(types, ti, false, &mut cache))
            .collect()
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::TypeRecord;

    /// Records from index 0x1000 on.
    struct Records(Vec<(u16, Vec<u8>)>);

    impl TypeSource for Records {
        fn record(&self, ti: TypeIndex) -> Option<TypeRecord<'_>> {
            let i = ti.0.checked_sub(TypeIndex::FIRST_NON_SIMPLE)? as usize;
            let (kind, data) = self.0.get(i)?;
            Some(TypeRecord { kind: *kind, data })
        }

        fn records(&self) -> Box<dyn Iterator<Item = (TypeIndex, TypeRecord<'_>)> + '_> {
            Box::new(self.0.iter().enumerate().map(|(i, (kind, data))| {
                (
                    TypeIndex(TypeIndex::FIRST_NON_SIMPLE + i as u32),
                    TypeRecord { kind: *kind, data },
                )
            }))
        }
    }

    /// An `LF_STRUCTURE` of `size` bytes with the fields `field_list`.
    fn structure(field_list: u32, size: u64, name: &[u8]) -> (u16, Vec<u8>) {
        let mut data = Vec::new();
        data.extend_from_slice(&0u16.to_le_bytes()); // count
        data.extend_from_slice(&0u16.to_le_bytes()); // properties
        for ti in [field_list, 0, 0] {
            data.extend_from_slice(&ti.to_le_bytes());
        }
        data.extend_from_slice(&leaf::LF_UQUADWORD.to_le_bytes());
        data.extend_from_slice(&size.to_le_bytes());
        data.extend_from_slice(name);
        data.push(0);
        (leaf::LF_STRUCTURE, data)
    }

    /// A member of an empty structure or a flexible array takes no room;
    /// one of a structure with no definition has a size that isn't known.
    #[test]
    fn no_room_is_not_unknown() {
        let member = |ty: u32| {
            let mut field = leaf::LF_MEMBER.to_le_bytes().to_vec();
            field.extend_from_slice(&3u16.to_le_bytes()); // public
            field.extend_from_slice(&ty.to_le_bytes());
            field.extend_from_slice(&0u16.to_le_bytes()); // offset
            field.extend_from_slice(b"m\0");
            (leaf::LF_FIELDLIST, field)
        };
        let mut declared = structure(0, 0, b"Declared");
        declared.1[2..4].copy_from_slice(&0x80u16.to_le_bytes()); // forward
        let mut array = Vec::new();
        array.extend_from_slice(&0x74u32.to_le_bytes()); // int
        array.extend_from_slice(&0x23u32.to_le_bytes()); // unsigned __int64
        array.extend_from_slice(&0u16.to_le_bytes()); // size
        array.push(0); // name
        let types = Records(vec![
            structure(0, 0, b"Empty"),
            declared,
            (leaf::LF_ARRAY, array),
            member(0x1000),
            member(0x1001),
            member(0x1002),
            structure(0x1003, 4, b"OfEmpty"),
            structure(0x1004, 4, b"OfDeclared"),
            structure(0x1005, 4, b"OfArray"),
        ]);
        let incomplete = |ti| layout(&types, TypeIndex(ti)).unwrap().incomplete;
        assert!(!incomplete(0x1006));
        assert!(incomplete(0x1007));
        assert!(!incomplete(0x1008));
        let formatter = TypeFormatter { types: &types };
        assert_eq!(formatter.size_of(TypeIndex(0x1000)), Some(0));
        assert_eq!(formatter.size_of(TypeIndex(0x1001)), None);
    }

    /// A class whose vfptr's type and virtual base are a structure of
    /// 2^64 - 1 bytes: no alignment holds it, and the virtual base is left
    /// out rather than the alignment overflowing.
    #[test]
    fn virtual_base_too_large_to_align() {
        let mut fields = Vec::new();
        fields.extend_from_slice(&leaf::LF_VFUNCTAB.to_le_bytes());
        fields.extend_from_slice(&0u16.to_le_bytes());
        fields.extend_from_slice(&0x1002u32.to_le_bytes());
        fields.extend_from_slice(&leaf::LF_VBCLASS.to_le_bytes());
        fields.extend_from_slice(&0u16.to_le_bytes()); // attributes
        fields.extend_from_slice(&0x1002u32.to_le_bytes()); // base
        fields.extend_from_slice(&0x0603u32.to_le_bytes()); // vbptr type
        fields.extend_from_slice(&8u16.to_le_bytes()); // vbptr offset
        fields.extend_from_slice(&1u16.to_le_bytes()); // vbtable index
        let types = Records(vec![
            (leaf::LF_FIELDLIST, fields),
            structure(0x1000, 16, b"Derived"),
            structure(0, u64::MAX, b"Huge"),
        ]);
        let layout = layout(&types, TypeIndex(0x1001)).unwrap();
        assert!(layout.parts.iter().all(|p| p.kind != PartKind::VirtualBase));
        assert_eq!(all(&types).len(), 2);
    }
}

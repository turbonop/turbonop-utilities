//! Type names and layouts, from DWARF's type DIEs.
//!
//! Names are C++, in the style of the PDB backend's (`const char *`,
//! `int[3]`, `int (int, char)`), but keep typedefs' names (`uint32_t`),
//! which DWARF records and PDB doesn't. A Rust unit's are Rust: rustc names
//! nearly all of its types itself (`&str`, `*mut T`, `(u8, u16)`), and an
//! array is `[T; 3]`.
//!
//! Layouts: a structure's bases (an empty one takes no space),
//! members (bitfields by DWARF 4's `DW_AT_data_bit_offset`, or DWARF 2 and
//! 3's `DW_AT_bit_offset` from the storage unit's most significant bit),
//! its vtable pointer (clang's and GCC's artificial `_vptr` member), and
//! its virtual bases, whose offsets are computed at run time and are
//! placed here after the rest of the object, aligned, in order.
//!
//! Variants (`DW_TAG_variant_part`: rustc's enums): each variant's members,
//! and the discriminants it is live for. rustc gives each variant one
//! member, of a structure of its own inside the enum, as large as the enum:
//! that structure's members are the variant's, and it is no type of its
//! own among [`DwarfInfo::layouts`].

use turbonop_hash::Map as HashMap;
use turbonop_hash::Set as HashSet;

use turbonop_core::Endian;
use turbonop_dwarf::consts::*;
use turbonop_dwarf::{Abbrevs, Die, Unit, Value};

use super::{DwarfInfo, Threads, VOID, Walk, to_ref};
use crate::layout::{
    DiscriminantRange, Layout, Part, PartKind, Selector, Variant, VariantPart, fill,
};
use crate::{TypeRef, TypeSpelling};

/// How deep a name is written, and how long it grows.
const MAX_NAME_DEPTH: u32 = 20;
const MAX_NAME_LEN: usize = 4096;
/// How deep empty-base checks go.
const MAX_BASE_DEPTH: u32 = 64;
/// How deep variants' own variants are read.
const MAX_VARIANT_DEPTH: u32 = 8;
/// How many definitions are laid out before the same types' are let go.
const LAID_OUT_AT_ONCE: usize = 1 << 15;

impl DwarfInfo<'_> {
    /// Whose spelling `ty` is named in: its unit's.
    pub fn type_spelling(&self, ty: TypeRef) -> TypeSpelling {
        match self.meta_of(ty) {
            Some(m) if m.rust => TypeSpelling::Rust,
            _ => TypeSpelling::Cpp,
        }
    }

    /// See [`crate::DebugInfo::compiland_spelling`].
    pub fn compiland_spelling(&self, compiland: u32) -> TypeSpelling {
        let mut units = self.index().units.iter();
        if units.any(|m| m.compiland == Some(compiland) && m.rust) {
            TypeSpelling::Rust
        } else {
            TypeSpelling::Cpp
        }
    }

    /// See [`crate::DebugInfo::rust_compilands`].
    pub fn rust_compilands(&self) -> Vec<bool> {
        let mut out = Vec::new();
        for m in self.index().units.iter().filter(|m| m.rust) {
            let Some(at) = m.compiland.and_then(|c| usize::try_from(c).ok()) else {
                continue;
            };
            if out.len() <= at {
                out.resize(at + 1, false);
            }
            out[at] = true;
        }
        out
    }

    /// The type's name: C++, or in a Rust unit, Rust.
    pub fn type_name(&self, ty: TypeRef) -> String {
        let mut out = String::new();
        self.write_name(ty, &mut out, 0);
        out
    }

    fn write_name(&self, ty: TypeRef, out: &mut String, depth: u32) {
        if out.len() > MAX_NAME_LEN || depth > MAX_NAME_DEPTH {
            if !out.ends_with("...") {
                out.push_str("...");
            }
            return;
        }
        if ty == VOID {
            out.push_str("void");
            return;
        }
        let Some((u, a, d)) = self.die(ty) else {
            out.push_str(&format!("<type {:#x}>", ty.0));
            return;
        };
        let target = self.type_of(&u, &d);
        match d.tag {
            DW_TAG_BASE_TYPE | DW_TAG_UNSPECIFIED_TYPE => {
                out.push_str(&Self::string(&u, &d, DW_AT_NAME).unwrap_or_else(|| "void".into()));
            }
            DW_TAG_TYPEDEF
            | DW_TAG_STRUCTURE_TYPE
            | DW_TAG_CLASS_TYPE
            | DW_TAG_UNION_TYPE
            | DW_TAG_INTERFACE_TYPE
            | DW_TAG_ENUMERATION_TYPE => out.push_str(&self.qualified_name(ty)),
            DW_TAG_CONST_TYPE | DW_TAG_VOLATILE_TYPE | DW_TAG_ATOMIC_TYPE => {
                let word = match d.tag {
                    DW_TAG_CONST_TYPE => "const",
                    DW_TAG_VOLATILE_TYPE => "volatile",
                    _ => "_Atomic",
                };
                // A qualified pointer: `T * const`; anything else: `const T`.
                if self.is_pointer(target) {
                    self.write_name(target, out, depth + 1);
                    out.push(' ');
                    out.push_str(word);
                } else {
                    out.push_str(word);
                    out.push(' ');
                    self.write_name(target, out, depth + 1);
                }
            }
            // A signed pointer (arm64e): `void *__ptrauth(2, 0, 77)`, as
            // the source says it (its key, whether its address is blended
            // in, and its discriminator).
            DW_TAG_LLVM_PTRAUTH_TYPE => {
                self.write_name(target, out, depth + 1);
                let value =
                    |attr| Self::uint(&u, &d, attr).unwrap_or_else(|| u64::from(d.flag(attr)));
                out.push_str(&format!(
                    "__ptrauth({}, {}, {})",
                    value(DW_AT_LLVM_PTRAUTH_KEY),
                    value(DW_AT_LLVM_PTRAUTH_ADDRESS_DISCRIMINATED),
                    value(DW_AT_LLVM_PTRAUTH_EXTRA_DISCRIMINATOR),
                ));
            }
            DW_TAG_RESTRICT_TYPE => {
                self.write_name(target, out, depth + 1);
                out.push_str(" __restrict");
            }
            // (rustc names its pointers: `&T`, `*mut T`, `fn(u8) -> T`.)
            DW_TAG_POINTER_TYPE if d.attr(DW_AT_NAME).is_some() => {
                out.push_str(&Self::string(&u, &d, DW_AT_NAME).unwrap_or_default());
            }
            // (But for those inside a reference to a slice, a string, or a
            // trait object, whose own names say what they are.)
            DW_TAG_POINTER_TYPE if self.type_spelling(ty) == TypeSpelling::Rust => {
                out.push('*');
                self.write_name(target, out, depth + 1);
            }
            DW_TAG_POINTER_TYPE | DW_TAG_REFERENCE_TYPE | DW_TAG_RVALUE_REFERENCE_TYPE => {
                self.write_name(target, out, depth + 1);
                out.push_str(match d.tag {
                    DW_TAG_POINTER_TYPE => " *",
                    DW_TAG_REFERENCE_TYPE => " &",
                    _ => " &&",
                });
            }
            DW_TAG_PTR_TO_MEMBER_TYPE => {
                self.write_name(target, out, depth + 1);
                out.push(' ');
                if let Some(c) = d
                    .attr(DW_AT_CONTAINING_TYPE)
                    .and_then(|a| self.reference(&u, a))
                {
                    self.write_name(c, out, depth + 1);
                }
                out.push_str("::*");
            }
            DW_TAG_ARRAY_TYPE if self.type_spelling(ty) == TypeSpelling::Rust => {
                out.push('[');
                self.write_name(target, out, depth + 1);
                match self.array_count(&u, &d) {
                    Some(n) => out.push_str(&format!("; {n}]")),
                    // (A slice, at the end of a structure.)
                    None => out.push(']'),
                }
            }
            DW_TAG_ARRAY_TYPE => {
                self.write_name(target, out, depth + 1);
                let dims: Vec<Die<'_>> = u
                    .children(a, &d)
                    .into_iter()
                    .filter(|c| c.tag == DW_TAG_SUBRANGE_TYPE)
                    .collect();
                if dims.is_empty() {
                    out.push_str("[]");
                }
                for c in dims.iter().take(32) {
                    match Self::uint(&u, c, DW_AT_COUNT).or_else(|| {
                        let upper = Self::uint(&u, c, DW_AT_UPPER_BOUND)?;
                        let lower = Self::uint(&u, c, DW_AT_LOWER_BOUND).unwrap_or(0);
                        upper.checked_sub(lower)?.checked_add(1)
                    }) {
                        Some(n) => out.push_str(&format!("[{n}]")),
                        None => out.push_str("[]"),
                    }
                }
            }
            DW_TAG_SUBROUTINE_TYPE => {
                self.write_name(target, out, depth + 1);
                out.push_str(" (");
                let mut first = true;
                for c in u.children(a, &d) {
                    let arg = match c.tag {
                        DW_TAG_FORMAL_PARAMETER => Some(self.type_of(&u, &c)),
                        DW_TAG_UNSPECIFIED_PARAMETERS => None,
                        _ => continue,
                    };
                    if !first {
                        out.push_str(", ");
                    }
                    first = false;
                    match arg {
                        Some(t) => self.write_name(t, out, depth + 1),
                        None => out.push_str("..."),
                    }
                    if out.len() > MAX_NAME_LEN {
                        break;
                    }
                }
                out.push(')');
            }
            _ => out.push_str(&format!("<tag {:#x}>", d.tag)),
        }
    }

    /// The enumerators of enumeration `ty` (see [`crate::DebugInfo::enumerators`]).
    pub fn enumerators(&self, ty: TypeRef) -> Option<crate::Enumerators> {
        let at = self.through(ty, None);
        let (u, a, d) = self.die(at)?;
        if d.tag != DW_TAG_ENUMERATION_TYPE {
            return None;
        }
        // Signed if its underlying type is (or, with none named, if any
        // enumerator is negative).
        let underlying = self.type_of(&u, &d);
        let signed_type = (underlying != VOID).then(|| {
            matches!(
                self.type_shape(underlying),
                crate::TypeShape::Basic {
                    kind: crate::BasicType::Int | crate::BasicType::Long | crate::BasicType::Char,
                    ..
                }
            )
        });
        let mut any_negative = false;
        let mut values = Vec::new();
        for c in u.children(a, &d) {
            if c.tag != DW_TAG_ENUMERATOR {
                continue;
            }
            let Some(v) = c.attr(DW_AT_CONST_VALUE) else {
                continue;
            };
            let bits = match v.value {
                Value::Sint(n) => {
                    any_negative |= n < 0;
                    n as u64
                }
                _ => u.uint(&v.value).unwrap_or(0),
            };
            values.push((Self::string(&u, &c, DW_AT_NAME).unwrap_or_default(), bits));
        }
        Some(crate::Enumerators {
            signed: signed_type.unwrap_or(any_negative),
            values,
        })
    }

    fn is_pointer(&self, ty: TypeRef) -> bool {
        self.die(ty).is_some_and(|(_, _, d)| {
            matches!(
                d.tag,
                DW_TAG_POINTER_TYPE
                    | DW_TAG_REFERENCE_TYPE
                    | DW_TAG_RVALUE_REFERENCE_TYPE
                    | DW_TAG_PTR_TO_MEMBER_TYPE
                    | DW_TAG_LLVM_PTRAUTH_TYPE
            )
        })
    }

    /// Where a member or base lies in its object: `DW_AT_data_member_location`
    /// as a constant, or as an expression that adds one.
    fn member_offset(u: &Unit<'_>, d: &Die<'_>) -> Option<u64> {
        let a = d.attr(DW_AT_DATA_MEMBER_LOCATION)?;
        if let Value::Block(b) = a.value {
            let mut r = turbonop_dwarf::Reader::new(b, 1, u.sections().endian);
            return match *b.first()? {
                DW_OP_PLUS_UCONST => r.uleb().filter(|_| r.is_empty()),
                DW_OP_CONSTU => r.uleb().filter(|_| r.is_empty()),
                _ => None,
            };
        }
        u.uint(&a.value)
    }

    /// Whether a class has no data: no members, vtable pointer, or virtual
    /// bases, and only empty bases.
    fn is_empty_class(&self, ty: TypeRef) -> bool {
        self.is_empty_class_in(ty, 0, &mut HashMap::default())
    }

    /// [`Self::is_empty_class`], each class's answer kept in `known`: a
    /// hostile hierarchy whose classes share bases (each with two bases that
    /// are both the next) would otherwise take time exponential in its
    /// depth. (A class is taken as not empty while its own bases are being
    /// looked at, which ends a cycle.)
    fn is_empty_class_in(
        &self,
        ty: TypeRef,
        depth: u32,
        known: &mut HashMap<TypeRef, bool>,
    ) -> bool {
        if let Some(&e) = known.get(&ty) {
            return e;
        }
        if depth > MAX_BASE_DEPTH {
            return false;
        }
        known.insert(ty, false);
        let e = self.is_empty_class_uncached(ty, depth, known);
        known.insert(ty, e);
        e
    }

    fn is_empty_class_uncached(
        &self,
        ty: TypeRef,
        depth: u32,
        known: &mut HashMap<TypeRef, bool>,
    ) -> bool {
        let at = self.through(ty, None);
        let Some((u, a, d)) = self.die(at) else {
            return false;
        };
        if !matches!(
            d.tag,
            DW_TAG_STRUCTURE_TYPE | DW_TAG_CLASS_TYPE | DW_TAG_INTERFACE_TYPE
        ) || d.flag(DW_AT_DECLARATION)
        {
            return false;
        }
        u.children(a, &d).iter().all(|c| match c.tag {
            DW_TAG_MEMBER => c.flag(DW_AT_DECLARATION) || c.flag(DW_AT_EXTERNAL),
            DW_TAG_INHERITANCE => {
                c.attr(DW_AT_VIRTUALITY).is_none()
                    && self.is_empty_class_in(self.type_of(&u, c), depth + 1, known)
            }
            DW_TAG_VARIANT_PART => false,
            _ => true,
        })
    }

    /// The layout of type `ty` (see [`crate::DebugInfo::layout`]).
    pub fn layout(&self, ty: TypeRef) -> Option<Layout> {
        let at = self.through(ty, None);
        let (u, a, d) = self.die(at)?;
        if !matches!(
            d.tag,
            DW_TAG_STRUCTURE_TYPE | DW_TAG_CLASS_TYPE | DW_TAG_UNION_TYPE | DW_TAG_INTERFACE_TYPE
        ) || d.flag(DW_AT_DECLARATION)
        {
            return None;
        }
        let size = Self::uint(&u, &d, DW_AT_BYTE_SIZE)?;
        let union = d.tag == DW_TAG_UNION_TYPE;
        let pointer = u64::from(u.address_size);
        let mut incomplete = false;
        let mut parts = Vec::new();
        let mut vbases = Vec::new();
        let mut variant_parts = Vec::new();
        // The structures inside this one, which may be its variants'.
        let mut nested = HashSet::default();
        let typed = |mut p: Part, ty: TypeRef| {
            p.type_name = self.type_name(ty);
            p.ty = ty;
            p
        };
        for c in u.children(a, &d) {
            match c.tag {
                DW_TAG_INHERITANCE => {
                    let base = self.through(self.type_of(&u, &c), None);
                    if c.attr(DW_AT_VIRTUALITY).is_some() {
                        vbases.push(base);
                        continue;
                    }
                    let offset = Self::member_offset(&u, &c).unwrap_or(0);
                    let size = if self.is_empty_class(base) {
                        0
                    } else {
                        self.type_size(base).unwrap_or_else(|| {
                            incomplete = true;
                            0
                        })
                    };
                    parts.push(typed(Part::new(offset, size, PartKind::Base), base));
                }
                DW_TAG_MEMBER => {
                    let mut part = self.member(&u, &c, &mut incomplete);
                    self.fit(&mut part, size);
                    parts.extend(part);
                }
                DW_TAG_VARIANT_PART => variant_parts.push(c),
                DW_TAG_STRUCTURE_TYPE => {
                    nested.insert(to_ref(u.source, u.section, c.offset));
                }
                _ => {}
            }
        }
        // Virtual bases, after the rest, in order, each at its own
        // alignment (the Itanium ABI's placement; MSVC's, which the PDB
        // backend follows, first rounds up to a pointer's).
        if !vbases.is_empty() {
            let end = parts
                .iter()
                .map(|p| p.offset.saturating_add(p.size))
                .max()
                .unwrap_or(0);
            let mut at = end;
            for &b in &vbases {
                let size = self.type_size(b).unwrap_or(0);
                let align = size
                    .clamp(1, pointer.max(1))
                    .next_power_of_two()
                    .min(pointer.max(1));
                at = at.checked_next_multiple_of(align).unwrap_or(u64::MAX);
                parts.push(typed(Part::new(at, size, PartKind::VirtualBase), b));
                at = at.saturating_add(size);
            }
        }
        parts.sort_by_key(by_place);
        let name = self.qualified_name(at);
        let mut l = fill(name.clone(), size, union, parts);
        l.ty = at;
        l.spelling = self.type_spelling(at);
        l.key = if crate::layout::is_anonymous(&name) {
            // (Anonymous types can't be told apart by name.)
            format!("{name}@{:#x}", at.0)
        } else {
            name
        };
        if !variant_parts.is_empty() {
            let variant_parts = variant_parts
                .iter()
                .map(|c| self.variant_part(&u, a, c, size, &mut nested, &mut incomplete))
                .collect();
            l = l.with_variant_parts(variant_parts);
        }
        l.incomplete = incomplete;
        Some(l)
    }

    /// The part the member `c` is; none for a static member, which isn't in
    /// the object. `incomplete` is set if its size isn't known.
    fn member(&self, u: &Unit<'_>, c: &Die<'_>, incomplete: &mut bool) -> Option<Part> {
        if c.flag(DW_AT_DECLARATION) || c.flag(DW_AT_EXTERNAL) {
            return None;
        }
        let name = Self::string(u, c, DW_AT_NAME).unwrap_or_default();
        let ty = self.type_of(u, c);
        let offset = Self::member_offset(u, c);
        if c.flag(DW_AT_ARTIFICIAL) && name.starts_with("_vptr") {
            let pointer = u64::from(u.address_size);
            return Some(Part::new(offset.unwrap_or(0), pointer, PartKind::VfPtr));
        }
        let mut p = if let Some(bits) = Self::uint(u, c, DW_AT_BIT_SIZE) {
            let unit = Self::uint(u, c, DW_AT_BYTE_SIZE)
                .or_else(|| self.type_size(ty))
                .filter(|&n| n > 0 && n <= 16)
                .unwrap_or(4);
            let (unit_at, first) = match Self::uint(u, c, DW_AT_DATA_BIT_OFFSET) {
                Some(dbo) => {
                    let at = dbo / (unit * 8) * unit;
                    (at, dbo - at * 8)
                }
                None => {
                    let at = offset.unwrap_or(0);
                    let from_top = Self::uint(u, c, DW_AT_BIT_OFFSET).unwrap_or(0);
                    let first = match u.sections().endian {
                        Endian::Little => (unit * 8).saturating_sub(from_top).saturating_sub(bits),
                        Endian::Big => from_top,
                    };
                    (at, first)
                }
            };
            let mut p = Part::new(unit_at, unit, PartKind::Member);
            p.bits = Some((
                u8::try_from(first).unwrap_or(u8::MAX),
                u8::try_from(bits).unwrap_or(u8::MAX),
            ));
            p
        } else {
            // (0 is the size of what takes no room: Rust's `()`, C's empty
            // structures, and its flexible array members.)
            let size = self.type_size(ty).unwrap_or_else(|| {
                *incomplete |= !self.is_unbounded_array(ty);
                0
            });
            Part::new(offset.unwrap_or(0), size, PartKind::Member)
        };
        p.name = name;
        p.type_name = self.type_name(ty);
        p.ty = ty;
        Some(p)
    }

    /// Corrects the size of a Rust function kept as a member, of a type of
    /// `size` bytes: it takes no room (its type is the function itself), but
    /// rustc describes it as a pointer to one. Where such a pointer wouldn't
    /// fit, that is what it is.
    fn fit<'p>(&self, parts: impl IntoIterator<Item = &'p mut Part>, size: u64) {
        for p in parts {
            if p.offset.saturating_add(p.size) > size
                && p.bits.is_none()
                && self.type_spelling(p.ty) == TypeSpelling::Rust
                && matches!(self.die(p.ty), Some((_, _, d)) if d.tag == DW_TAG_POINTER_TYPE)
            {
                p.size = 0;
            }
        }
    }

    /// The variant part `d` of a type of `size` bytes, whose structures not
    /// yet known to be a variant's own are `nested`.
    fn variant_part(
        &self,
        u: &Unit<'_>,
        abbrevs: &Abbrevs,
        d: &Die<'_>,
        size: u64,
        nested: &mut HashSet<TypeRef>,
        incomplete: &mut bool,
    ) -> VariantPart {
        // (A reference that leads to no member: the discriminants are
        // known, but not where they are.)
        let discriminant = d
            .attr(DW_AT_DISCR)
            .and_then(|a| self.reference(u, a))
            .and_then(|r| self.die(r))
            .filter(|(_, _, m)| m.tag == DW_TAG_MEMBER)
            .and_then(|(u, _, m)| self.member(&u, &m, incomplete))
            .map(|mut p| {
                p.kind = PartKind::Discriminant;
                p
            });
        let signed = discriminant.as_ref().is_some_and(|p| self.is_signed(p.ty));
        let bytes = discriminant.as_ref().map_or(0, |p| p.size);
        let recorded = d.attr(DW_AT_DISCR).is_some();
        let mut variants: Vec<Variant> = u
            .children(abbrevs, d)
            .iter()
            .filter(|c| c.tag == DW_TAG_VARIANT)
            .map(|c| {
                let mut members = Vec::new();
                self.variant_members(u, abbrevs, c, 0, &mut members, incomplete);
                self.fit(&mut members, size);
                let selector = match selector(u, c, signed, bytes) {
                    Some(s) => s,
                    None if recorded && !has_discriminants(c) => Selector::Otherwise,
                    None => Selector::Unrecorded,
                };
                // Its one member's structure's members, for it.
                let own = match members.as_slice() {
                    [only] if only.offset == 0 && only.size == size => {
                        let at = self.through(only.ty, None);
                        nested
                            .remove(&at)
                            .then(|| self.structure_members(at, incomplete))
                            .flatten()
                            .map(|(name, mut parts)| {
                                self.fit(&mut parts, size);
                                // (A coroutine's states: numbers, of
                                // structures named `Unresumed`, `Suspend0`.)
                                let number = only.name.bytes().all(|b| b.is_ascii_digit());
                                let name = name.filter(|_| number);
                                (name.unwrap_or_else(|| only.name.clone()), parts)
                            })
                    }
                    _ => None,
                };
                let (name, mut parts) = own.unwrap_or_else(|| {
                    let name = Self::string(u, c, DW_AT_NAME)
                        .or_else(|| members.first().map(|m| m.name.clone()));
                    (name.unwrap_or_default(), members)
                });
                parts.sort_by_key(by_place);
                Variant {
                    name,
                    selector,
                    uninhabited: parts.iter().any(|p| p.type_name == "!"),
                    parts,
                }
            })
            .collect();
        // With no discriminant, the one that can be is it.
        if !recorded && variants.iter().all(|v| v.selector == Selector::Unrecorded) {
            let mut possible = variants.iter_mut().filter(|v| !v.uninhabited);
            if let (Some(only), None) = (possible.next(), possible.next()) {
                only.selector = Selector::Always;
            }
        }
        VariantPart {
            discriminant,
            signed,
            variants,
        }
    }

    /// The members of the variant `d`, and those of its own variants (which
    /// no Rust enum has: they aren't told apart here).
    fn variant_members(
        &self,
        u: &Unit<'_>,
        abbrevs: &Abbrevs,
        d: &Die<'_>,
        depth: u32,
        out: &mut Vec<Part>,
        incomplete: &mut bool,
    ) {
        if depth > MAX_VARIANT_DEPTH {
            *incomplete = true;
            return;
        }
        for c in u.children(abbrevs, d) {
            match c.tag {
                DW_TAG_MEMBER => out.extend(self.member(u, &c, incomplete)),
                DW_TAG_VARIANT_PART | DW_TAG_VARIANT => {
                    self.variant_members(u, abbrevs, &c, depth + 1, out, incomplete);
                }
                _ => {}
            }
        }
    }

    /// The name and members of the structure `ty`, if it has nothing else.
    fn structure_members(
        &self,
        ty: TypeRef,
        incomplete: &mut bool,
    ) -> Option<(Option<String>, Vec<Part>)> {
        let (u, a, d) = self.die(ty)?;
        let children = u.children(a, &d);
        if children
            .iter()
            .any(|c| matches!(c.tag, DW_TAG_INHERITANCE | DW_TAG_VARIANT_PART))
        {
            return None;
        }
        let members = children.iter().filter(|c| c.tag == DW_TAG_MEMBER);
        let parts = members
            .filter_map(|c| self.member(&u, c, incomplete))
            .collect();
        Some((Self::string(&u, &d, DW_AT_NAME), parts))
    }

    /// Whether `ty` is a signed number.
    fn is_signed(&self, ty: TypeRef) -> bool {
        matches!(
            self.type_shape(ty),
            crate::TypeShape::Basic {
                kind: crate::BasicType::Int | crate::BasicType::Long | crate::BasicType::Char,
                ..
            }
        )
    }

    /// Every defined class, structure, and union (one per key), with its
    /// layout; not the structures that are only a variant's members (see
    /// [`VariantPart`]).
    pub fn layouts(&self) -> Result<Vec<Layout>, turbonop_core::Error> {
        /// What each unit has: the definitions (each with the DIE it is
        /// in), and the types of variants' members, by the type the
        /// variants are of.
        #[derive(Default)]
        struct Found {
            defs: Vec<(Option<TypeRef>, TypeRef)>,
            variants: Vec<(TypeRef, TypeRef)>,
        }
        let units = self.walk(Threads::Pool, |found: &mut Found, w| {
            let d = w.die;
            if d.tag == DW_TAG_MEMBER
                && let [.., of, part, variant] = w.stack
                && (part.tag, variant.tag) == (DW_TAG_VARIANT_PART, DW_TAG_VARIANT)
            {
                found.variants.push((of.at, self.type_of(w.unit, d)));
            }
            if matches!(
                d.tag,
                DW_TAG_STRUCTURE_TYPE
                    | DW_TAG_CLASS_TYPE
                    | DW_TAG_UNION_TYPE
                    | DW_TAG_INTERFACE_TYPE
            ) && !d.flag(DW_AT_DECLARATION)
                && d.attr(DW_AT_BYTE_SIZE).is_some()
            {
                found.defs.push((w.stack.last().map(|s| s.at), w.at));
            }
            Walk::Into
        });
        let mut defs = Vec::new();
        let mut variants = HashSet::default();
        for mut unit in units {
            defs.append(&mut unit.defs);
            variants.extend(unit.variants);
        }
        let mut seen = HashSet::default();
        let mut out = Vec::new();
        // (A type is defined in each unit that uses it: a part's are laid
        // out at once, and only the first of each kept, before the next's.)
        for part in defs.chunks(LAID_OUT_AT_ONCE) {
            let laid = turbonop_par::map_balanced(part, 64, |&(within, at)| {
                if let Some(of) = within
                    && variants.contains(&(of, at))
                    && self.type_size(of) == self.type_size(at)
                {
                    return None;
                }
                self.layout(at)
            });
            for l in laid.into_iter().flatten() {
                if seen.insert(l.key.clone()) {
                    out.push(l);
                }
            }
        }
        Ok(out)
    }
}

/// Parts are in order of their offset, then their first bit.
fn by_place(p: &Part) -> (u64, u8) {
    (p.offset, p.bits.map_or(0, |b| b.0))
}

/// Whether the variant `d` says which discriminants it is live for (an empty
/// list says none: it is live for those no other is).
fn has_discriminants(d: &Die<'_>) -> bool {
    d.attr(DW_AT_DISCR_VALUE).is_some()
        || d.attr(DW_AT_DISCR_LIST)
            .is_some_and(|a| !matches!(a.value, Value::Block([])))
}

/// The discriminants the variant `d` is live for, if it says (and they can
/// be read); the discriminant is `size` bytes (0: not known).
fn selector(u: &Unit<'_>, d: &Die<'_>, signed: bool, size: u64) -> Option<Selector> {
    let mask = match size {
        1..16 => (1 << (size * 8)) - 1,
        _ => u128::MAX,
    };
    if let Some(a) = d.attr(DW_AT_DISCR_VALUE) {
        let value = match a.value {
            Value::Uint(v) => u128::from(v),
            Value::Sint(v) => i128::from(v) as u128,
            Value::Data(b) | Value::Block(b) => integer(b, u.sections().endian, signed)?,
            _ => return None,
        } & mask;
        return Some(Selector::Values(vec![DiscriminantRange {
            first: value,
            last: value,
        }]));
    }
    let Value::Block(b) = d.attr(DW_AT_DISCR_LIST)?.value else {
        return None;
    };
    let mut r = turbonop_dwarf::Reader::new(b, 0, u.sections().endian);
    let mut ranges = Vec::new();
    while !r.is_empty() {
        let kind = r.u8()?;
        let mut value = || {
            let v = if signed {
                i128::from(r.sleb()?) as u128
            } else {
                u128::from(r.uleb()?)
            };
            Some(v & mask)
        };
        let first = value()?;
        let last = match kind {
            DW_DSC_LABEL => first,
            DW_DSC_RANGE => value()?,
            _ => return None,
        };
        ranges.push(DiscriminantRange { first, last });
    }
    (!ranges.is_empty()).then_some(Selector::Values(ranges))
}

/// The integer of up to 16 bytes `b` holds. A signed one is written in as
/// few bytes as hold it (LLVM writes an `i64`'s -5 as the one byte 0xFB),
/// and so is extended by its sign.
fn integer(b: &[u8], endian: Endian, signed: bool) -> Option<u128> {
    if b.is_empty() || b.len() > 16 {
        return None;
    }
    let join = |v: u128, &x: &u8| (v << 8) | u128::from(x);
    let value = match endian {
        Endian::Little => b.iter().rev().fold(0, join),
        Endian::Big => b.iter().fold(0, join),
    };
    let above = u32::try_from((16 - b.len()) * 8).ok()?;
    Some(if signed {
        (((value << above) as i128) >> above) as u128
    } else {
        value
    })
}

//! The layouts of classes, structures, and unions, from debug metadata.
//!
//! A member's place is recorded in bits. A bitfield's storage unit is of its
//! type's size, as DWARF's backend has it, where its bits are; and a virtual
//! base, whose offset only the running program computes, is placed after the
//! rest of the object, aligned, in order.
//!
//! A Rust enum has a variant part (`DW_TAG_variant_part`): a member for each
//! variant, of a structure of its own inside the enum and as large, with the
//! discriminant it is live for. That structure's members are the variant's,
//! and it is no type of its own among [`BitcodeInfo::layouts`].

use turbonop_dwarf::consts::*;
use turbonop_hash::{Map as HashMap, Set as HashSet};
use turbonop_llvm_bitcode::tables::METADATA_COMPOSITE_TYPE;

use super::types::{Node, flags};
use super::{BitcodeInfo, text};
use crate::layout::{
    DiscriminantRange, Layout, Part, PartKind, Selector, Variant, VariantPart, fill,
};
use crate::{TypeRef, TypeSpelling};

/// How deep empty-base checks go.
const MAX_BASE_DEPTH: u32 = 64;

impl<'data> BitcodeInfo<'data> {
    /// Whether a class has no data: no members, vtable pointer, or virtual
    /// bases, and only empty bases. Each class's answer is kept in `known`:
    /// bases can share bases. (A class is taken as not empty while its own
    /// bases are being looked at, which ends a cycle.)
    fn is_empty_class(&self, ty: TypeRef, depth: u32, known: &mut HashMap<TypeRef, bool>) -> bool {
        let at = self.through(ty, None);
        if let Some(&e) = known.get(&at) {
            return e;
        }
        if depth > MAX_BASE_DEPTH {
            return false;
        }
        known.insert(at, false);
        let Some(n) = self.type_node(at) else {
            return false;
        };
        let is_empty = n.is_class()
            && !n.is_declaration()
            && n.list(11)
                .into_iter()
                .flatten()
                .all(|(_, e)| match e.tag() {
                    DW_TAG_MEMBER => e.has(flags::STATIC_MEMBER),
                    DW_TAG_INHERITANCE => {
                        !e.has(flags::VIRTUAL) && self.is_empty_class(e.ty(6), depth + 1, known)
                    }
                    DW_TAG_VARIANT_PART => false,
                    _ => true,
                });
        known.insert(at, is_empty);
        is_empty
    }

    /// A base or virtual base.
    fn base(&self, offset: u64, size: u64, kind: PartKind, ty: TypeRef) -> Part {
        let mut p = Part::new(offset, size, kind);
        p.type_name = self.type_name(ty);
        p.ty = ty;
        p
    }

    /// See [`crate::DebugInfo::layout`].
    pub(crate) fn layout(&self, ty: TypeRef) -> Option<Layout> {
        let at = self.through(ty, None);
        let n = self.type_node(at)?;
        if !(n.is_class() || n.is_union()) || n.is_declaration() {
            return None;
        }
        let size = self.type_size(at)?;
        let mut incomplete = false;
        let mut parts = Vec::new();
        let mut virtual_bases = Vec::new();
        let mut variant_parts = Vec::new();
        let mut known = HashMap::default();
        for (_, e) in n.list(11).into_iter().flatten() {
            match e.tag() {
                DW_TAG_INHERITANCE => {
                    let base = self.through(e.ty(6), None);
                    if e.has(flags::VIRTUAL) {
                        virtual_bases.push(base);
                        continue;
                    }
                    let size = match self.is_empty_class(base, 0, &mut known) {
                        true => 0,
                        false => self.type_size(base).unwrap_or_else(|| {
                            incomplete = true;
                            0
                        }),
                    };
                    let offset = e.bits(9).unwrap_or(0) / 8;
                    parts.push(self.base(offset, size, PartKind::Base, base));
                }
                DW_TAG_MEMBER => {
                    let mut part = self.member(&e, &mut incomplete);
                    self.fit(&mut part, size);
                    parts.extend(part);
                }
                DW_TAG_VARIANT_PART => variant_parts.push(e),
                _ => {}
            }
        }
        // (The Itanium ABI's placement, which DWARF's backend follows too.)
        let ends = parts.iter().map(|p| p.offset.saturating_add(p.size));
        let mut end = ends.max().unwrap_or(0);
        for base in virtual_bases {
            let size = self.type_size(base).unwrap_or(0);
            let pointer = n.pointer_size().max(1);
            let align = size.clamp(1, pointer).next_power_of_two().min(pointer);
            end = end.checked_next_multiple_of(align).unwrap_or(u64::MAX);
            parts.push(self.base(end, size, PartKind::VirtualBase, base));
            end = end.saturating_add(size);
        }
        parts.sort_by_key(by_place);
        let name = self.qualified_name(at);
        let mut l = fill(name.clone(), size, n.is_union(), parts);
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
                .map(|e| self.variant_part(e, at, size, &mut incomplete))
                .collect();
            l = l.with_variant_parts(variant_parts);
        }
        l.incomplete = incomplete;
        Some(l)
    }

    /// The part the member `e` is; none for a static member, which isn't in
    /// the object. `incomplete` is set if its size isn't known.
    fn member(&self, e: &Node<'_, 'data>, incomplete: &mut bool) -> Option<Part> {
        if e.has(flags::STATIC_MEMBER) {
            return None;
        }
        let name = text(e.string(2));
        let ty = e.ty(6);
        let bits = e.bits(9).unwrap_or(0);
        if e.has(flags::ARTIFICIAL) && name.starts_with("_vptr") {
            return Some(Part::new(bits / 8, e.pointer_size(), PartKind::VfPtr));
        }
        let size = self.type_size(ty);
        let mut p = if e.has(flags::BIT_FIELD) {
            let unit = size.filter(|&n| n > 0 && n <= 16).unwrap_or(4);
            let at = bits / (unit * 8) * unit;
            let mut p = Part::new(at, unit, PartKind::Member);
            let narrow = |n: u64| u8::try_from(n).unwrap_or(u8::MAX);
            p.bits = Some((narrow(bits - at * 8), narrow(e.bits(7).unwrap_or(0))));
            p
        } else {
            // (0 is the size of what takes no room: Rust's `()`, C's empty
            // structures, and its flexible array members.)
            let size = size.unwrap_or_else(|| {
                *incomplete = true;
                0
            });
            Part::new(bits / 8, size, PartKind::Member)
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
                && self
                    .type_node(p.ty)
                    .is_some_and(|n| n.tag() == DW_TAG_POINTER_TYPE)
            {
                p.size = 0;
            }
        }
    }

    /// The variant part `e` of the type `of`, of `size` bytes.
    fn variant_part(
        &self,
        e: &Node<'_, 'data>,
        of: TypeRef,
        size: u64,
        incomplete: &mut bool,
    ) -> VariantPart {
        let recorded = e.node(16);
        let discriminant = recorded
            .and_then(|d| self.member(&d, incomplete))
            .map(|mut p| {
                p.kind = PartKind::Discriminant;
                p
            });
        let signed = discriminant.as_ref().is_some_and(|p| self.is_signed(p.ty));
        let mask = match discriminant.as_ref().map_or(0, |p| p.size) {
            bytes @ 1..16 => (1 << (bytes * 8)) - 1,
            _ => u128::MAX,
        };
        let mut variants: Vec<Variant> = e
            .list(11)
            .into_iter()
            .flatten()
            .filter(|(_, v)| v.tag() == DW_TAG_MEMBER)
            .map(|(_, v)| {
                let selector = match v.constant(11).map(|value| value & mask) {
                    Some(value) => Selector::Values(vec![DiscriminantRange {
                        first: value,
                        last: value,
                    }]),
                    None if recorded.is_some() && v.op(11) == 0 => Selector::Otherwise,
                    None => Selector::Unrecorded,
                };
                let (name, mut parts) = self.variant(&v, of, size, incomplete);
                self.fit(&mut parts, size);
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
        if recorded.is_none() && variants.iter().all(|v| v.selector == Selector::Unrecorded) {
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

    /// The name and members of the variant whose member is `v`, of the type
    /// `of`: its structure's.
    fn variant(
        &self,
        v: &Node<'_, 'data>,
        of: TypeRef,
        size: u64,
        incomplete: &mut bool,
    ) -> (String, Vec<Part>) {
        let name = text(v.string(2));
        let own = self.type_node(self.through(v.ty(6), None)).filter(|n| {
            let is_inside = self.through(n.ty(5), None) == of && self.is_as_large(n, size);
            let elements = || n.list(11).into_iter().flatten();
            let is_plain = || elements().all(|(_, e)| e.tag() != DW_TAG_INHERITANCE);
            n.tag() == DW_TAG_VARIANT || (n.is_class() && is_inside && is_plain())
        });
        let Some(n) = own else {
            return (name, self.member(v, incomplete).into_iter().collect());
        };
        let members = n.list(11).into_iter().flatten();
        let parts = members
            .filter(|(_, e)| e.tag() == DW_TAG_MEMBER)
            .filter_map(|(_, e)| self.member(&e, incomplete))
            .collect();
        // (A coroutine's states: numbers, of structures named `Unresumed`,
        // `Suspend0`.)
        let is_number = name.bytes().all(|b| b.is_ascii_digit());
        match n.string(2) {
            own if is_number && !own.is_empty() => (text(own), parts),
            _ => (name, parts),
        }
    }

    fn is_as_large(&self, n: &Node<'_, 'data>, size: u64) -> bool {
        n.bits(7).is_some_and(|bits| bits.div_ceil(8) == size)
    }

    /// See [`crate::DebugInfo::layouts`]: every one defined, one per key,
    /// but for the structures that are only a variant's members.
    pub(crate) fn layouts(&self) -> Vec<Layout> {
        let mut definitions = Vec::new();
        let mut variants = HashSet::default();
        self.spaces().each(self, |at, n| {
            if n.code != METADATA_COMPOSITE_TYPE {
                return;
            }
            if n.tag() == DW_TAG_VARIANT_PART {
                let members = n.list(11).into_iter().flatten();
                variants.extend(members.map(|(_, e)| (n.ty(5), self.through(e.ty(6), None))));
            } else if (n.is_class() || n.is_union()) && !n.is_declaration() {
                definitions.push((n.ty(5), at));
            }
        });
        let laid = turbonop_par::map_balanced(&definitions, 64, |&(within, at)| {
            if variants.contains(&(within, at)) && self.type_size(within) == self.type_size(at) {
                return None;
            }
            self.layout(at)
        });
        let mut seen = HashSet::default();
        let mut laid: Vec<Layout> = laid.into_iter().flatten().collect();
        laid.retain(|l| seen.insert(l.key.clone()));
        laid
    }
}

/// Parts are in order of their offset, then their first bit.
fn by_place(p: &Part) -> (u64, u8) {
    (p.offset, p.bits.map_or(0, |b| b.0))
}

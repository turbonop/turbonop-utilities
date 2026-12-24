//! One type's layout, as it is answered.

use serde::{Serialize, Serializer};
use turbonop_debuginfo::layout::{self, PartKind, Selector};
use turbonop_debuginfo::{DebugInfo, TypeRef, TypeShape};

use super::owned::Owned;
use crate::managed;

/// A type's layout.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Layout {
    /// Its name.
    pub name: String,
    /// Its size in bytes; none, if it isn't recorded (a .NET type's, unless
    /// its layout is explicit: the runtime decides it).
    pub size: Option<u64>,
    /// Whether it is a union.
    pub is_union: bool,
    /// The bytes that hold nothing, unused bits counted in whole bytes; 0
    /// if that isn't known (`incomplete`).
    pub waste: u64,
    /// Bytes of padding.
    pub padding: u64,
    /// Bits of bitfields' storage that no bitfield uses.
    pub bit_padding: u64,
    /// Whether its padding isn't known: it has a member of a type with no
    /// definition, or where its members are isn't recorded.
    pub incomplete: bool,
    /// Its parts that are always there, and its holes, by offset (and bit).
    pub parts: Vec<Part>,
    /// What depends on which variant is live (a Rust enum's).
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub variant_parts: Vec<VariantPart>,
    /// What it owns in the image, if that was asked for.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub owns: Option<Owned>,
    /// Why its size, or where its members are, isn't known, if so.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub notes: Vec<String>,
}

/// A part of a layout: a base, a member, a table's pointer, or a hole.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Part {
    /// From the start of the type; none, if it isn't recorded (the parts are
    /// then in the order declared).
    pub offset: Option<u64>,
    /// In bytes (a bitfield's: its storage's); none, if it isn't recorded.
    pub size: Option<u64>,
    /// A bitfield's (or a hole among them) first bit.
    pub bit: Option<u8>,
    /// How many bits it has.
    pub bits: Option<u8>,
    /// What it is.
    #[serde(serialize_with = "label")]
    pub kind: PartKind,
    /// A member's name (empty for the others).
    pub name: String,
    /// Its type (empty for a hole).
    #[serde(rename = "type")]
    pub type_name: String,
    /// The class, structure, or union that is its type (or its elements'),
    /// which has a layout of its own: see [`super::Which::Reference`].
    pub expand: Option<u64>,
}

/// A part of a type that is one of several variants at a time.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct VariantPart {
    /// Where the value that tells them apart is; none, if there is none.
    pub discriminant: Option<Part>,
    /// The variants, as declared.
    pub variants: Vec<Variant>,
}

/// One variant.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Variant {
    /// Its name.
    pub name: String,
    /// When it is the live one, if that is recorded.
    pub when: Option<When>,
    /// Whether it can't be.
    pub uninhabited: bool,
    /// Its members.
    pub parts: Vec<Part>,
}

/// When a variant is the live one. (Serialized as its text.)
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum When {
    /// When the discriminant is one of these: `3`, `1..=4, 7`. (Text, for
    /// they can be past what a JSON number holds.)
    Discriminant(String),
    /// When the discriminant is no other variant's.
    Otherwise,
    /// Always: no other can be.
    Always,
}

impl std::fmt::Display for When {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            When::Discriminant(values) => values,
            When::Otherwise => "otherwise",
            When::Always => "always",
        })
    }
}

impl Serialize for When {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(self)
    }
}

fn label<S: Serializer>(kind: &PartKind, serializer: S) -> Result<S::Ok, S::Error> {
    crate::word(&kind.label(), serializer)
}

impl Layout {
    pub(super) fn of(debug: &DebugInfo<'_>, l: &layout::Layout) -> Self {
        Self {
            name: l.name.clone(),
            size: l.sized.then_some(l.size),
            is_union: l.union,
            waste: l.waste(),
            padding: l.padding,
            bit_padding: l.bit_padding,
            incomplete: l.incomplete,
            parts: l
                .parts
                .iter()
                .map(|p| Part {
                    offset: l.placed.then_some(p.offset),
                    ..Part::of(debug, p)
                })
                .collect(),
            variant_parts: l
                .variant_parts
                .iter()
                .map(|v| VariantPart::of(debug, v))
                .collect(),
            owns: None,
            notes: (managed::LAYOUTS.of(debug))
                .filter(|_| !(l.placed && l.sized))
                .map(str::to_string)
                .into_iter()
                .collect(),
        }
    }
}

impl Part {
    pub(super) fn of(debug: &DebugInfo<'_>, p: &layout::Part) -> Self {
        let typed = matches!(
            p.kind,
            PartKind::Base | PartKind::VirtualBase | PartKind::Member
        );
        Self {
            offset: Some(p.offset),
            // (No .NET type has a size of 0: that is one not recorded.)
            size: Some(p.size).filter(|&s| s > 0 || debug.clr().is_none()),
            bit: p.bits.map(|b| b.0),
            bits: p.bits.map(|b| b.1),
            kind: p.kind,
            name: p.name.clone(),
            type_name: p.type_name.clone(),
            expand: (typed && p.ty.0 != 0)
                .then(|| expandable(debug, p.ty))
                .flatten(),
        }
    }
}

impl VariantPart {
    fn of(debug: &DebugInfo<'_>, part: &layout::VariantPart) -> Self {
        let when = |selector: &Selector| match selector {
            Selector::Values(_) => part.selector_text(selector).map(When::Discriminant),
            Selector::Otherwise => Some(When::Otherwise),
            Selector::Always => Some(When::Always),
            Selector::Unrecorded => None,
        };
        Self {
            discriminant: part.discriminant.as_ref().map(|p| Part::of(debug, p)),
            variants: part
                .variants
                .iter()
                .map(|v| Variant {
                    name: v.name.clone(),
                    when: when(&v.selector),
                    uninhabited: v.uninhabited,
                    parts: v.parts.iter().map(|p| Part::of(debug, p)).collect(),
                })
                .collect(),
        }
    }
}

/// The class, structure, or union a part's type is (through cv-modifiers
/// and arrays), to show its own layout below the part's.
fn expandable(debug: &DebugInfo<'_>, ty: TypeRef) -> Option<u64> {
    let mut at = ty;
    for _ in 0..32 {
        match debug.type_shape(at) {
            TypeShape::Modified { base, .. } => at = base,
            TypeShape::Array { element, .. } => at = element,
            TypeShape::Udt { .. } => return Some(at.0),
            _ => return None,
        }
    }
    None
}

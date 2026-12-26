//! Rust's enums, as rustc describes them in a PDB, whose type records have
//! no variants.
//!
//! An enum `E` with data (or a coroutine) is a union, `enum2$<E>`, of:
//!
//! - `variant0`, `variant1`, ...: each a structure `enum2$<E>::Variant0` as
//!   large as the enum, whose one member, `value`, is of the structure
//!   `enum2$<E>::Name`, named as the variant and with its fields. (A variant
//!   that can't be may be left out.)
//! - `tag`: the number that tells which is live, a tag of its own or a
//!   niche; or `tag128_lo` and `tag128_hi`, the halves of a 16-byte one; or
//!   neither, if only one variant can be, or none.
//!
//! The tag's values for which a variant is live are constants among the
//! global symbols, named as static members of its structure:
//! `enum2$<E>::Variant0::DISCR_EXACT`, or `DISCR_BEGIN` and `DISCR_END` (a
//! range, both included, which can wrap); for a 16-byte tag,
//! `DISCR128_EXACT_LO` and `DISCR128_EXACT_HI` and so on.
//!
//! A union that is anything else than that is left as the union it is.

use turbonop_codeview::layout::{self as records, RUST_NEVER};
use turbonop_codeview::symbols::Symbol;
use turbonop_codeview::types::{Numeric, TypeSource};
use turbonop_codeview::{TypeFormatter, TypeIndex};
use turbonop_pdb::SymbolHash;

use super::{BasicType, PdbInfo, TypeShape, cpp_names, rust_names, simple_shape, to_ref};
use crate::TypeSpelling;
use crate::layout::{
    DiscriminantRange, Layout, Part, PartKind, Selector, Variant, VariantPart, fill,
};

/// The most fields an enum's variants have between them (a hostile file's
/// variants can all be of one large structure).
const MAX_FIELDS: usize = 1 << 16;

/// Reads the enums of a PDB.
pub(super) struct RustEnums<'a, 'data> {
    info: &'a PdbInfo<'data>,
    types: &'a (dyn TypeSource + Sync),
    /// The global symbols, if they can be read.
    globals: Option<SymbolHash<'a>>,
    /// Whether the parts' types are to be named.
    named: bool,
}

/// An enum.
pub(super) struct RustEnum {
    /// Its layout, with its variants.
    pub layout: Layout,
    /// The keys of the structures that only describe its variants.
    pub own: Vec<String>,
}

/// The union's members that say which variant is live.
#[derive(Default)]
struct Tags<'l> {
    tag: Option<&'l records::Part>,
    low: Option<&'l records::Part>,
    high: Option<&'l records::Part>,
}

impl<'data> PdbInfo<'data> {
    pub(super) fn rust_enums<'a>(
        &'a self,
        types: &'a (dyn TypeSource + Sync),
        named: bool,
    ) -> RustEnums<'a, 'data> {
        RustEnums {
            info: self,
            types,
            globals: self.pdb.globals().ok(),
            named,
        }
    }
}

impl RustEnums<'_, '_> {
    /// The enum that the union `l` is, if it is one.
    pub fn read(&self, l: &records::Layout) -> Option<RustEnum> {
        if !l.union || !l.name.starts_with("enum2$<") || !l.name.ends_with('>') {
            return None;
        }
        let mut tags = Tags::default();
        let mut variants = Vec::new();
        let mut own = Vec::new();
        let mut incomplete = false;
        let mut fields = 0;
        let mut last = None;
        for p in &l.parts {
            if p.kind != records::PartKind::Member || p.bits.is_some() {
                return None;
            }
            let place = match p.name.as_str() {
                "tag" => &mut tags.tag,
                "tag128_lo" => &mut tags.low,
                "tag128_hi" => &mut tags.high,
                name => {
                    let number: u32 = name.strip_prefix("variant")?.parse().ok()?;
                    // (Each once, in order.)
                    if last.is_some_and(|l| l >= number) || p.offset != 0 {
                        return None;
                    }
                    last = Some(number);
                    let (variant, complete) = self.variant(l, p.ty, number, &mut own)?;
                    incomplete |= !complete;
                    fields += variant.parts.len();
                    if fields > MAX_FIELDS {
                        return None;
                    }
                    variants.push((number, variant));
                    continue;
                }
            };
            if place.replace(p).is_some() {
                return None;
            }
        }
        // (rustc leaves all of them out of an enum that has none that can
        // be.)
        if variants.is_empty() && !(l.rust && l.parts.is_empty()) {
            return None;
        }
        let (mut discriminant, signed) = tags.discriminant()?;
        let (name, recorded, spelling) = if l.rust {
            let (name, recorded) = rust_names::respell(l.name.clone());
            (name, recorded, TypeSpelling::Rust)
        } else {
            (cpp_names::respell(l.name.clone()), None, TypeSpelling::Cpp)
        };
        if let Some(d) = &mut discriminant
            && self.named
            && d.ty.0 != 0
        {
            d.type_name = self.info.type_name_as(d.ty, spelling);
        }
        let mut variants: Vec<Variant> = match &discriminant {
            Some(d) => variants
                .into_iter()
                .map(|(number, mut v)| {
                    let of = format!("{}::Variant{number}", l.name);
                    v.selector = self.selector(&of, d.size).unwrap_or(Selector::Unrecorded);
                    v
                })
                .collect(),
            None => variants.into_iter().map(|(_, v)| v).collect(),
        };
        if discriminant.is_none() {
            // With no tag, the one variant that can be is it.
            let mut possible = variants.iter_mut().filter(|v| !v.uninhabited);
            if let (Some(only), None) = (possible.next(), possible.next()) {
                only.selector = Selector::Always;
            }
        }
        let mut layout =
            fill(name, l.size, false, Vec::new()).with_variant_parts(vec![VariantPart {
                discriminant,
                signed,
                variants,
            }]);
        layout.ty = to_ref(l.ti);
        layout.recorded = recorded;
        layout.spelling = spelling;
        layout.key.clone_from(&l.key);
        layout.incomplete = incomplete;
        Some(RustEnum { layout, own })
    }

    /// Variant `number` of the enum `l`, described by the structure `ty`
    /// (when it is live isn't looked up here), and whether all its fields'
    /// sizes are known. The structures that describe it are added to `own`.
    fn variant(
        &self,
        l: &records::Layout,
        ty: TypeIndex,
        number: u32,
        own: &mut Vec<String>,
    ) -> Option<(Variant, bool)> {
        let inside = |name: &str| -> Option<String> {
            Some(name.strip_prefix(&l.name)?.strip_prefix("::")?.to_string())
        };
        let around = records::layout_unnamed(self.types, ty)?;
        if inside(&around.name)? != format!("Variant{number}") {
            return None;
        }
        let [value] = around.parts.as_slice() else {
            return None;
        };
        if value.name != "value" || value.offset != 0 || value.bits.is_some() {
            return None;
        }
        own.push(around.key);
        let mut variant = Variant {
            name: String::new(),
            selector: Selector::Unrecorded,
            uninhabited: false,
            parts: Vec::new(),
        };
        let Some(structure) = records::layout_unnamed(self.types, value.ty) else {
            // (Declared, but not defined here.)
            let types = self.types;
            variant.name = inside(&TypeFormatter { types }.name(value.ty))?;
            return Some((variant, false));
        };
        variant.name = inside(&structure.name)?;
        let complete = !structure.incomplete;
        own.push(structure.key.clone());
        let structure = self.info.neutral_layout(structure, self.named);
        variant.parts = structure.parts;
        variant.parts.retain(|p| !p.kind.is_padding());
        variant.uninhabited = variant.parts.iter().any(|p| p.type_name == RUST_NEVER);
        Some((variant, complete))
    }

    /// When the variant whose structure is named `of` is live, by a tag of
    /// `size` bytes.
    fn selector(&self, of: &str, size: u64) -> Option<Selector> {
        let mask = match size {
            1..16 => (1 << (size * 8)) - 1,
            _ => u128::MAX,
        };
        let value = |which: &str| -> Option<u128> {
            Some(if size == 16 {
                let low = self.constant(&format!("{of}::DISCR128_{which}_LO"))?;
                let high = self.constant(&format!("{of}::DISCR128_{which}_HI"))?;
                u128::from(high) << 64 | u128::from(low)
            } else {
                u128::from(self.constant(&format!("{of}::DISCR_{which}"))?) & mask
            })
        };
        let (first, last) = match value("EXACT") {
            Some(exact) => (exact, exact),
            None => (value("BEGIN")?, value("END")?),
        };
        Some(Selector::Values(vec![DiscriminantRange { first, last }]))
    }

    /// The value of the global constant `name`.
    fn constant(&self, name: &str) -> Option<u64> {
        let mut found = self.info.pdb.find_in(self.globals.as_ref()?, name);
        found.find_map(|record| match record.parse().ok()? {
            Symbol::Constant {
                value: value @ (Numeric::Signed(_) | Numeric::Unsigned(_)),
                ..
            } => Some(value.as_u64()),
            _ => None,
        })
    }
}

impl Tags<'_> {
    /// The discriminant, if there is one, and whether it is signed; `None`
    /// if the members aren't as rustc writes them.
    fn discriminant(&self) -> Option<(Option<Part>, bool)> {
        let of = |p: &records::Part, size| {
            let mut part = Part::new(p.offset, size, PartKind::Discriminant);
            part.ty = to_ref(p.ty);
            part
        };
        match (self.tag, self.low, self.high) {
            (None, None, None) => Some((None, false)),
            (Some(tag), None, None) if (1..=8).contains(&tag.size) => {
                let signed = tag.ty.is_simple()
                    && matches!(
                        simple_shape(tag.ty.0),
                        TypeShape::Basic {
                            kind: BasicType::Int | BasicType::Long | BasicType::Char,
                            ..
                        }
                    );
                Some((Some(of(tag, tag.size)), signed))
            }
            // (Two halves, each an unsigned number: whether the whole is
            // signed isn't recorded, and it has no type of its own.)
            (None, Some(low), Some(high))
                if (low.size, high.size) == (8, 8)
                    && low.offset.checked_add(8) == Some(high.offset) =>
            {
                Some((
                    Some(Part::new(low.offset, 16, PartKind::Discriminant)),
                    false,
                ))
            }
            _ => None,
        }
    }
}

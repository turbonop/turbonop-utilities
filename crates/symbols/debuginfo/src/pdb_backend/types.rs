//! Classes, their layouts, and the other types.

use super::*;

impl<'data> PdbInfo<'data> {
    pub fn classes(&self) -> Result<Vec<Class>> {
        use turbonop_codeview::types::{Field, leaf};
        let types = self.pdb.types()?;
        // (Every record indexed, then read on every core.)
        let count = u32::try_from(types.build_offsets().len()).unwrap_or(u32::MAX);
        let first = types.begin().0;
        let indexes: Vec<u32> = (first..first.saturating_add(count)).collect();
        let classes: Vec<Option<Class>> = turbonop_par::map(&indexes, 4096, |&i| {
            let ti = TypeIndex(i);
            let rec = types.record(ti)?;
            if !leaf::is_class(rec.kind) {
                return None;
            }
            let udt = rec.udt()?;
            if udt.is_forward_ref() || udt.field_list.0 == 0 {
                return None;
            }
            let (name, recorded) = if udt.is_rust() {
                rust_names::respell(lossy(udt.name))
            } else {
                (cpp_names::respell(lossy(udt.name)), None)
            };
            let mut class = Class {
                name,
                recorded,
                ty: to_ref(ti),
                bases: Vec::new(),
                methods: Vec::new(),
            };
            // A field list can continue in others (LF_INDEX); bounded.
            let mut list = udt.field_list;
            for _ in 0..64 {
                let Some(fields) = types.record(list) else {
                    break;
                };
                let mut next = None;
                for f in fields.fields() {
                    match f {
                        Field::BaseClass { ty, .. } | Field::VirtualBaseClass { ty, .. } => {
                            class.bases.push(to_ref(types.resolve_forward(ty)));
                        }
                        Field::OneMethod {
                            attributes,
                            ty,
                            name,
                            ..
                        } => class.methods.push(Method {
                            name: lossy(name),
                            ty: to_ref(ty),
                            kind: method_kind(attributes),
                        }),
                        Field::Method {
                            method_list, name, ..
                        } => {
                            if let Some(ml) = types.record(method_list) {
                                for (attributes, ty) in ml.method_list() {
                                    class.methods.push(Method {
                                        name: lossy(name),
                                        ty: to_ref(ty),
                                        kind: method_kind(attributes),
                                    });
                                }
                            }
                        }
                        Field::Index { ty } => next = Some(ty),
                        _ => {}
                    }
                }
                match next {
                    Some(n) if n != list => list = n,
                    _ => break,
                }
            }
            Some(class)
        });
        Ok(classes.into_iter().flatten().collect())
    }

    pub fn type_size(&self, ty: TypeRef) -> Option<u64> {
        let types = self.pdb.types().ok()?;
        TypeFormatter { types }.size_of(index(ty))
    }

    pub fn enumerators(&self, ty: TypeRef) -> Option<crate::Enumerators> {
        use turbonop_codeview::types::{Field, leaf};
        let types = self.pdb.types().ok()?;
        let ti = types.resolve_forward(index(ty));
        let rec = types.record(ti)?;
        if rec.kind != leaf::LF_ENUM {
            return None;
        }
        let udt = rec.udt()?;
        let signed = matches!(
            simple_shape(udt.underlying.0),
            TypeShape::Basic {
                kind: BasicType::Int | BasicType::Long | BasicType::Char,
                ..
            }
        ) && udt.underlying.is_simple();
        let mut values = Vec::new();
        if let Some(list) = types.record(udt.field_list) {
            for field in list.fields() {
                if let Field::Enumerate { value, name, .. } = field {
                    values.push((String::from_utf8_lossy(name).into_owned(), value.as_u64()));
                }
            }
        }
        Some(crate::Enumerators { signed, values })
    }

    pub fn layout(&self, ty: TypeRef) -> Option<crate::layout::Layout> {
        let types = self.pdb.types().ok()?;
        let l = turbonop_codeview::layout::layout_unnamed(types, index(ty))?;
        Some(match self.rust_enums(types, true).read(&l) {
            Some(e) => e.layout,
            None => self.neutral_layout(l, true),
        })
    }

    /// A PDB type's parts, laid out with the holes between them; their types
    /// named, if `named`.
    pub(super) fn neutral_layout(
        &self,
        l: turbonop_codeview::layout::Layout,
        named: bool,
    ) -> crate::layout::Layout {
        use crate::layout::PartKind as K;
        use turbonop_codeview::layout::PartKind as P;
        let kind = |k: P| match k {
            P::Base => K::Base,
            P::VirtualBase => K::VirtualBase,
            P::VfPtr => K::VfPtr,
            P::VbPtr => K::VbPtr,
            // (Member, and kinds the PDB crate adds before this does.)
            _ => K::Member,
        };
        let (name, recorded, spelling) = if l.rust {
            let (name, recorded) = rust_names::respell(l.name);
            (name, recorded, crate::TypeSpelling::Rust)
        } else {
            (cpp_names::respell(l.name), None, crate::TypeSpelling::Cpp)
        };
        let parts = l
            .parts
            .into_iter()
            .map(|p| {
                let ty = to_ref(p.ty);
                let kind = kind(p.kind);
                // (A table's pointer has no type.)
                let typed = ty.0 != 0 || kind == K::Member;
                crate::layout::Part {
                    offset: p.offset,
                    size: p.size,
                    bits: p.bits,
                    kind,
                    name: p.name,
                    type_name: if named && typed && p.type_name.is_empty() {
                        self.type_name_as(ty, spelling)
                    } else if l.rust {
                        p.type_name
                    } else {
                        cpp_names::respell(p.type_name)
                    },
                    ty,
                }
            })
            .collect();
        let mut out = crate::layout::fill(name, l.size, l.union, parts);
        out.ty = to_ref(l.ti);
        out.recorded = recorded;
        out.spelling = spelling;
        out.key = l.key;
        out.incomplete = l.incomplete;
        out
    }

    pub fn layouts(&self) -> Result<Vec<crate::layout::Layout>> {
        let types = self.pdb.types()?;
        let enums = self.rust_enums(types, false);
        // (Each filled out on every core.)
        let read = turbonop_par::map_into(turbonop_codeview::layout::all(types), 1024, |l| {
            enums.read(&l).map_or_else(
                || (self.neutral_layout(l, false), Vec::new()),
                |e| (e.layout, e.own),
            )
        });
        // The structures that are only a Rust enum's variants are no types
        // of the program's.
        let mut own = HashSet::default();
        let mut layouts = Vec::with_capacity(read.len());
        for (layout, structures) in read {
            own.extend(structures);
            layouts.push(layout);
        }
        if !own.is_empty() {
            layouts.retain(|l| !own.contains(&l.key));
        }
        Ok(layouts)
    }

    pub fn type_shape(&self, ty: TypeRef) -> TypeShape {
        if index(ty).is_simple() {
            return simple_shape(index(ty).0);
        }
        let Ok(types) = self.pdb.types() else {
            return TypeShape::Unknown;
        };
        types.build_offsets();
        let Some(rec) = types.record(index(ty)) else {
            return TypeShape::Unknown;
        };
        record_shape(types, rec.kind, rec.data).unwrap_or(TypeShape::Unknown)
    }

    /// Where type `ty` is defined (its definition's, or a forward
    /// reference's definition's): the IPI stream's `LF_UDT_SRC_LINE` (the
    /// file a string ID) or `LF_UDT_MOD_SRC_LINE` (the file in the names
    /// stream) for it.
    pub fn type_definition(&self, ty: TypeRef) -> Option<(String, u32)> {
        use turbonop_codeview::types::leaf;
        let ids = self.pdb.ids().ok()?;
        let mut wanted = vec![ty.pdb_index().0];
        if let Ok(types) = self.pdb.types() {
            let defined = types.resolve_forward(ty.pdb_index()).0;
            if defined != wanted[0] {
                wanted.push(defined);
            }
        }
        let u32_at = |d: &[u8], at: usize| -> Option<u32> {
            Some(u32::from_le_bytes(d.get(at..at + 4)?.try_into().ok()?))
        };
        for (_, rec) in ids.iter() {
            if rec.kind != leaf::LF_UDT_SRC_LINE && rec.kind != leaf::LF_UDT_MOD_SRC_LINE {
                continue;
            }
            let d = rec.data;
            let Some(t) = u32_at(d, 0) else { continue };
            if !wanted.contains(&t) {
                continue;
            }
            let (src, line) = (u32_at(d, 4)?, u32_at(d, 8)?);
            let file = if rec.kind == leaf::LF_UDT_SRC_LINE {
                // An LF_STRING_ID: (substrings, unused for paths) then text.
                let s = ids.record(TypeIndex(src))?;
                if s.kind != leaf::LF_STRING_ID {
                    return None;
                }
                let text = s.data.get(4..)?;
                String::from_utf8_lossy(
                    &text[..turbonop_core::find_nul(text).unwrap_or(text.len())],
                )
                .into_owned()
            } else {
                self.pdb.names().ok()?.string(src)?.to_string()
            };
            return Some((file, line));
        }
        None
    }
}

/// The shape of a simple (built-in) type index: a basic type, or a pointer
/// to one by the index's mode bits.
/// A type index as a [`TypeRef`].
pub(super) fn to_ref(ti: TypeIndex) -> TypeRef {
    TypeRef(u64::from(ti.0))
}

/// A [`TypeRef`] as a type index (one wider than any is no type).
pub(super) fn index(r: TypeRef) -> TypeIndex {
    TypeIndex(u32::try_from(r.0).unwrap_or(0))
}

pub(super) fn simple_shape(ti: u32) -> TypeShape {
    use turbonop_codeview::types::simple::*;
    if !is_valid(ti) {
        return TypeShape::Unknown;
    }
    let mode = mode(ti);
    if mode != CV_TM_DIRECT {
        let size = match mode {
            CV_TM_NPTR => 2,
            CV_TM_FPTR | CV_TM_HPTR | CV_TM_NPTR32 => 4,
            CV_TM_FPTR32 => 6,
            CV_TM_NPTR64 => 8,
            CV_TM_NPTR128 => 16,
            _ => 0,
        };
        return TypeShape::Pointer {
            target: TypeRef(u64::from(kind(ti))),
            kind: PointerKind::Pointer,
            class: Option::None,
            qualifiers: Qualifiers::default(),
            size,
        };
    }
    use BasicType::*;
    let (kind, size) = match kind(ti) {
        T_NOTYPE => (None, 0),
        T_VOID => (Void, 0),
        T_HRESULT => (HResult, 4),
        T_CHAR | T_INT1 => (Int, 1),
        T_UCHAR | T_UINT1 => (UInt, 1),
        T_RCHAR => (Char, 1),
        T_WCHAR => (WideChar, 2),
        T_CHAR16 => (Char16, 2),
        T_CHAR32 => (Char32, 4),
        T_CHAR8 => (Char8, 1),
        T_SHORT | T_INT2 => (Int, 2),
        T_USHORT | T_UINT2 => (UInt, 2),
        T_LONG => (Long, 4),
        T_ULONG => (ULong, 4),
        T_INT4 => (Int, 4),
        T_UINT4 => (UInt, 4),
        T_QUAD | T_INT8 => (Int, 8),
        T_UQUAD | T_UINT8 => (UInt, 8),
        T_OCT | T_INT16 => (Int, 16),
        T_UOCT | T_UINT16 => (UInt, 16),
        T_BOOL08 => (Bool, 1),
        T_BOOL16 => (Bool, 2),
        T_BOOL32 => (Bool, 4),
        T_BOOL64 => (Bool, 8),
        T_REAL16 => (Float, 2),
        T_REAL32 => (Float, 4),
        T_REAL64 => (Float, 8),
        T_REAL80 => (Float, 10),
        T_REAL128 => (Float, 16),
        _ => return TypeShape::Unknown,
    };
    TypeShape::Basic { kind, size }
}

/// The shape of a type record.
pub(super) fn record_shape(
    types: &turbonop_pdb::TypeStream<'_>,
    kind: u16,
    data: &[u8],
) -> Option<TypeShape> {
    use turbonop_codeview::types::leaf;
    let mut r = Reader::new(data);
    let ti = |r: &mut Reader<'_>| r.u32_le().map(|t| TypeRef(u64::from(t))).ok();
    let qualifiers_of_modifier = |mods: u16| Qualifiers {
        is_const: mods & 1 != 0,
        is_volatile: mods & 2 != 0,
        is_unaligned: mods & 4 != 0,
        is_restrict: false,
    };
    // The argument types of an `LF_ARGLIST`.
    let args_of = |list: TypeRef| -> Vec<TypeRef> {
        let Some(rec) = types.record(index(list)) else {
            return Vec::new();
        };
        let mut r = Reader::new(rec.data);
        let count = r.u32_le().unwrap_or(0);
        (0..count)
            .map_while(|_| r.u32_le().ok().map(|t| TypeRef(u64::from(t))))
            .collect()
    };
    Some(match kind {
        leaf::LF_POINTER => {
            let target = ti(&mut r)?;
            let attrs = r.u32_le().ok()?;
            use turbonop_codeview::types::pointer::*;
            let kind = match (attrs >> PTRMODE_SHIFT) & PTRMODE_MASK {
                CV_PTR_MODE_LVREF => PointerKind::LValueReference,
                CV_PTR_MODE_PMEM | CV_PTR_MODE_PMFUNC => PointerKind::Member,
                CV_PTR_MODE_RVREF => PointerKind::RValueReference,
                _ => PointerKind::Pointer,
            };
            TypeShape::Pointer {
                target,
                kind,
                class: (kind == PointerKind::Member).then(|| ti(&mut r)).flatten(),
                qualifiers: Qualifiers {
                    is_const: attrs & ISCONST != 0,
                    is_volatile: attrs & ISVOLATILE != 0,
                    is_unaligned: attrs & ISUNALIGNED != 0,
                    is_restrict: attrs & ISRESTRICT != 0,
                },
                size: u64::from((attrs >> SIZE_SHIFT) & SIZE_MASK),
            }
        }
        leaf::LF_MODIFIER => TypeShape::Modified {
            base: ti(&mut r)?,
            qualifiers: qualifiers_of_modifier(r.u16_le().ok()?),
        },
        k if leaf::is_class(k) || leaf::is_union(k) => {
            let rec = turbonop_codeview::TypeRecord { kind, data };
            TypeShape::Udt {
                name: cpp_names::respell(lossy(rec.udt()?.name)),
            }
        }
        leaf::LF_ENUM => {
            let rec = turbonop_codeview::TypeRecord { kind, data };
            TypeShape::Enum {
                name: cpp_names::respell(lossy(rec.udt()?.name)),
            }
        }
        leaf::LF_ARRAY => {
            let element = ti(&mut r)?;
            let _index = ti(&mut r)?;
            let size = turbonop_codeview::types::read_numeric(&mut r)
                .ok()?
                .as_u64();
            TypeShape::Array { element, size }
        }
        leaf::LF_PROCEDURE => {
            let ret = ti(&mut r)?;
            r.skip(4).ok()?; // calling convention, attributes, count
            let args = args_of(ti(&mut r)?);
            TypeShape::Function {
                ret,
                args,
                class: None,
                this_qualifiers: None,
            }
        }
        leaf::LF_MFUNCTION => {
            let ret = ti(&mut r)?;
            let class = ti(&mut r)?;
            let this = ti(&mut r)?;
            r.skip(4).ok()?;
            let args = args_of(ti(&mut r)?);
            // `this` points to the (possibly qualified) class; a static
            // member function has no `this`.
            let this_qualifiers = (this.0 != 0).then(|| {
                let pointee = types.record(index(this)).and_then(|p| {
                    let mut r = Reader::new(p.data);
                    (p.kind == leaf::LF_POINTER)
                        .then(|| r.u32_le().ok())
                        .flatten()
                });
                pointee
                    .and_then(|t| types.record(TypeIndex(t)))
                    .filter(|m| m.kind == leaf::LF_MODIFIER)
                    .and_then(|m| {
                        let mut r = Reader::new(m.data);
                        r.u32_le().ok()?;
                        r.u16_le().ok().map(qualifiers_of_modifier)
                    })
                    .unwrap_or_default()
            });
            TypeShape::Function {
                ret,
                args,
                class: Some(class),
                this_qualifiers,
            }
        }
        _ => return None,
    })
}

/// A method's kind, from its attributes (`CV_fldattr_t`, bits 2-4).
pub(super) fn method_kind(attributes: u16) -> MethodKind {
    match (attributes >> 2) & 7 {
        1 => MethodKind::Virtual,
        2 => MethodKind::Static,
        3 => MethodKind::Friend,
        4 => MethodKind::IntroVirtual,
        5 => MethodKind::PureVirtual,
        6 => MethodKind::PureIntroVirtual,
        _ => MethodKind::Plain,
    }
}

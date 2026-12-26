//! The fields of a field list: members, bases, methods, enumerators.

use turbonop_core::Reader;

use super::{Numeric, TypeIndex, field_attr, leaf, read_numeric, read_type_index};

/// A member of a field list.
#[derive(Clone, Copy, Debug)]
pub enum Field<'a> {
    /// LF_BCLASS, LF_BINTERFACE: a base class at an offset.
    BaseClass {
        attributes: u16,
        ty: TypeIndex,
        offset: u64,
    },
    /// LF_VBCLASS, LF_IVBCLASS: a virtual base class (indirect: inherited
    /// through another), found through the vbtable.
    VirtualBaseClass {
        indirect: bool,
        attributes: u16,
        ty: TypeIndex,
        vbptr: TypeIndex,
        vbptr_offset: u64,
        vbtable_index: u64,
    },
    /// LF_MEMBER: a data member.
    Member {
        attributes: u16,
        ty: TypeIndex,
        offset: u64,
        name: &'a [u8],
    },
    /// LF_STMEMBER: a static data member.
    StaticMember {
        attributes: u16,
        ty: TypeIndex,
        name: &'a [u8],
    },
    /// LF_METHOD: an overloaded method's overloads (an LF_METHODLIST).
    Method {
        count: u16,
        method_list: TypeIndex,
        name: &'a [u8],
    },
    /// LF_ONEMETHOD: a method that isn't overloaded.
    OneMethod {
        attributes: u16,
        ty: TypeIndex,
        vtable_offset: Option<u32>,
        name: &'a [u8],
    },
    /// LF_NESTTYPE: a type declared in the class.
    NestedType { ty: TypeIndex, name: &'a [u8] },
    /// LF_ENUMERATE: an enumerator.
    Enumerate {
        attributes: u16,
        value: Numeric,
        name: &'a [u8],
    },
    /// LF_VFUNCTAB: the virtual function table pointer.
    VFuncTab { ty: TypeIndex },
    /// Continues in another field list.
    Index { ty: TypeIndex },
    /// A member kind not read here (the rest of the list is skipped).
    Unknown { kind: u16 },
}

/// The members of a field list ([`TypeRecord::fields`](super::TypeRecord::fields)).
pub struct FieldIter<'a> {
    pub(super) r: Reader<'a>,
}

impl<'a> Iterator for FieldIter<'a> {
    type Item = Field<'a>;

    fn next(&mut self) -> Option<Field<'a>> {
        // Skip padding bytes (LF_PAD0..LF_PAD15).
        while self
            .r
            .remaining()
            .first()
            .is_some_and(|&b| u16::from(b) >= leaf::LF_PAD0)
        {
            self.r.skip(1).ok()?;
        }
        let r = &mut self.r;
        let kind = r.u16_le().ok()?;
        let field = match kind {
            leaf::LF_BCLASS | leaf::LF_BINTERFACE => {
                let attributes = r.u16_le().ok()?;
                let ty = read_type_index(r).ok()?;
                let offset = read_numeric(r).ok()?.as_u64();
                Field::BaseClass {
                    attributes,
                    ty,
                    offset,
                }
            }
            leaf::LF_VBCLASS | leaf::LF_IVBCLASS => {
                let attributes = r.u16_le().ok()?;
                let ty = read_type_index(r).ok()?;
                let vbptr = read_type_index(r).ok()?;
                let vbptr_offset = read_numeric(r).ok()?.as_u64();
                let vbtable_index = read_numeric(r).ok()?.as_u64();
                Field::VirtualBaseClass {
                    indirect: kind == leaf::LF_IVBCLASS,
                    attributes,
                    ty,
                    vbptr,
                    vbptr_offset,
                    vbtable_index,
                }
            }
            leaf::LF_MEMBER => {
                let attributes = r.u16_le().ok()?;
                let ty = read_type_index(r).ok()?;
                let offset = read_numeric(r).ok()?.as_u64();
                Field::Member {
                    attributes,
                    ty,
                    offset,
                    name: r.cstr().ok()?,
                }
            }
            leaf::LF_STMEMBER => {
                let attributes = r.u16_le().ok()?;
                let ty = read_type_index(r).ok()?;
                Field::StaticMember {
                    attributes,
                    ty,
                    name: r.cstr().ok()?,
                }
            }
            leaf::LF_METHOD => {
                let count = r.u16_le().ok()?;
                let method_list = read_type_index(r).ok()?;
                Field::Method {
                    count,
                    method_list,
                    name: r.cstr().ok()?,
                }
            }
            leaf::LF_ONEMETHOD => {
                let attributes = r.u16_le().ok()?;
                let ty = read_type_index(r).ok()?;
                let vtable_offset = if field_attr::introduces_virtual(attributes) {
                    Some(r.u32_le().ok()?)
                } else {
                    None
                };
                Field::OneMethod {
                    attributes,
                    ty,
                    vtable_offset,
                    name: r.cstr().ok()?,
                }
            }
            leaf::LF_NESTTYPE => {
                let _pad0 = r.u16_le().ok()?;
                let ty = read_type_index(r).ok()?;
                Field::NestedType {
                    ty,
                    name: r.cstr().ok()?,
                }
            }
            leaf::LF_ENUMERATE => {
                let attributes = r.u16_le().ok()?;
                let value = read_numeric(r).ok()?;
                Field::Enumerate {
                    attributes,
                    value,
                    name: r.cstr().ok()?,
                }
            }
            leaf::LF_VFUNCTAB => {
                let _pad0 = r.u16_le().ok()?;
                Field::VFuncTab {
                    ty: read_type_index(r).ok()?,
                }
            }
            leaf::LF_INDEX => {
                let _pad0 = r.u16_le().ok()?;
                Field::Index {
                    ty: read_type_index(r).ok()?,
                }
            }
            _ => {
                // Unknown field kinds have unknown sizes: stop.
                self.r = Reader::new(&[]);
                return Some(Field::Unknown { kind });
            }
        };
        Some(field)
    }
}

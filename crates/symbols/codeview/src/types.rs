//! CodeView type records (leaves).

mod fields;
mod format;
mod numeric;
mod udt;

use turbonop_core::{Reader, Result};

pub use fields::{Field, FieldIter};
pub use format::{MAX_CHAIN, MAX_NAME_LEN, TypeFormatter, simple_type_name};
pub use numeric::{Numeric, read_numeric};
pub use udt::Udt;

/// A type index. Values below `0x1000` are built-in (simple) types.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct TypeIndex(pub u32);

impl TypeIndex {
    /// The first index of a type record (`CV_FIRST_NONPRIM`); those below
    /// are simple types (see [`simple`]).
    pub const FIRST_NON_SIMPLE: u32 = 0x1000;

    /// Whether it is a simple (built-in) type, below
    /// [`FIRST_NON_SIMPLE`](Self::FIRST_NON_SIMPLE).
    #[inline]
    pub fn is_simple(self) -> bool {
        self.0 < Self::FIRST_NON_SIMPLE
    }
}

/// Where type records come from: a PDB's TPI or IPI stream, or a COFF
/// object's `.debug$T` section.
pub trait TypeSource {
    /// The record with index `ti`.
    fn record(&self, ti: TypeIndex) -> Option<TypeRecord<'_>>;

    /// The definition a forward reference stands for (by unique name, or
    /// name), as debuggers resolve them; `ti` if there is none.
    fn resolve_forward(&self, ti: TypeIndex) -> TypeIndex {
        ti
    }

    /// Every record, in index order.
    fn records(&self) -> Box<dyn Iterator<Item = (TypeIndex, TypeRecord<'_>)> + '_>;
}

/// Simple (built-in) types, as cvinfo.h defines them: a type index below
/// [`TypeIndex::FIRST_NON_SIMPLE`] is a kind (`CV_TMASK | CV_SMASK`: a
/// `T_*` value) and a pointer mode (`CV_MMASK`: `CV_TM_*`).
#[allow(missing_docs)]
pub mod simple {
    pub const CV_SMASK: u32 = 0x000F;
    pub const CV_TMASK: u32 = 0x00F0;
    pub const CV_MMASK: u32 = 0x0700;
    pub const CV_MSHIFT: u32 = 8;
    /// The layout's reserved bit above the mode (`r mode type r sub`).
    pub const CV_RESERVED: u32 = 0x0800;

    /// Whether a simple type index is well formed: its reserved bit is
    /// clear.
    pub const fn is_valid(ti: u32) -> bool {
        ti & CV_RESERVED == 0
    }

    /// A simple type index's kind: its `T_*` value without a mode.
    pub const fn kind(ti: u32) -> u32 {
        ti & (CV_TMASK | CV_SMASK)
    }

    /// A simple type index's pointer mode (`CV_MODE`).
    pub const fn mode(ti: u32) -> u32 {
        (ti & CV_MMASK) >> CV_MSHIFT
    }

    // Pointer modes (`CV_prmode_e`).
    pub const CV_TM_DIRECT: u32 = 0;
    pub const CV_TM_NPTR: u32 = 1;
    pub const CV_TM_FPTR: u32 = 2;
    pub const CV_TM_HPTR: u32 = 3;
    pub const CV_TM_NPTR32: u32 = 4;
    pub const CV_TM_FPTR32: u32 = 5;
    pub const CV_TM_NPTR64: u32 = 6;
    pub const CV_TM_NPTR128: u32 = 7;

    // Kinds (`T_*`).
    pub const T_NOTYPE: u32 = 0x0000;
    pub const T_VOID: u32 = 0x0003;
    pub const T_HRESULT: u32 = 0x0008;
    pub const T_CHAR: u32 = 0x0010;
    pub const T_UCHAR: u32 = 0x0020;
    pub const T_RCHAR: u32 = 0x0070;
    pub const T_WCHAR: u32 = 0x0071;
    pub const T_CHAR16: u32 = 0x007A;
    pub const T_CHAR32: u32 = 0x007B;
    /// `char8_t` (newer than the published cvinfo.h).
    pub const T_CHAR8: u32 = 0x007C;
    pub const T_INT1: u32 = 0x0068;
    pub const T_UINT1: u32 = 0x0069;
    pub const T_SHORT: u32 = 0x0011;
    pub const T_USHORT: u32 = 0x0021;
    pub const T_INT2: u32 = 0x0072;
    pub const T_UINT2: u32 = 0x0073;
    pub const T_LONG: u32 = 0x0012;
    pub const T_ULONG: u32 = 0x0022;
    pub const T_INT4: u32 = 0x0074;
    pub const T_UINT4: u32 = 0x0075;
    pub const T_QUAD: u32 = 0x0013;
    pub const T_UQUAD: u32 = 0x0023;
    pub const T_INT8: u32 = 0x0076;
    pub const T_UINT8: u32 = 0x0077;
    pub const T_OCT: u32 = 0x0014;
    pub const T_UOCT: u32 = 0x0024;
    pub const T_INT16: u32 = 0x0078;
    pub const T_UINT16: u32 = 0x0079;
    pub const T_REAL16: u32 = 0x0046;
    pub const T_REAL32: u32 = 0x0040;
    pub const T_REAL64: u32 = 0x0041;
    pub const T_REAL80: u32 = 0x0042;
    pub const T_REAL128: u32 = 0x0043;
    pub const T_BOOL08: u32 = 0x0030;
    pub const T_BOOL16: u32 = 0x0031;
    pub const T_BOOL32: u32 = 0x0032;
    pub const T_BOOL64: u32 = 0x0033;
    pub const T_CPLX32: u32 = 0x0050;
    pub const T_CPLX64: u32 = 0x0051;
    pub const T_BIT: u32 = 0x0060;
}

/// `lfPointer`'s attributes (`lfPointerAttr`): bit fields.
#[allow(missing_docs)]
pub mod pointer {
    /// `ptrmode`: bits 5-7.
    pub const PTRMODE_SHIFT: u32 = 5;
    pub const PTRMODE_MASK: u32 = 0x7;
    /// `isvolatile`.
    pub const ISVOLATILE: u32 = 1 << 9;
    /// `isconst`.
    pub const ISCONST: u32 = 1 << 10;
    /// `isunaligned`.
    pub const ISUNALIGNED: u32 = 1 << 11;
    /// `isrestrict`.
    pub const ISRESTRICT: u32 = 1 << 12;
    /// `size`: bits 13-18, the pointer's size in bytes.
    pub const SIZE_SHIFT: u32 = 13;
    pub const SIZE_MASK: u32 = 0x3F;

    // Pointer modes (`CV_ptrmode_e`).
    pub const CV_PTR_MODE_PTR: u32 = 0x00;
    pub const CV_PTR_MODE_LVREF: u32 = 0x01;
    pub const CV_PTR_MODE_PMEM: u32 = 0x02;
    pub const CV_PTR_MODE_PMFUNC: u32 = 0x03;
    pub const CV_PTR_MODE_RVREF: u32 = 0x04;
}

/// `lfModifier`'s attributes (`CV_modifier_t`).
#[allow(missing_docs)]
pub mod modifier {
    pub const MOD_CONST: u16 = 0x0001;
    pub const MOD_VOLATILE: u16 = 0x0002;
    pub const MOD_UNALIGNED: u16 = 0x0004;
}

/// Field attributes (`CV_fldattr_t`).
#[allow(missing_docs)]
pub mod field_attr {
    /// `mprop`: bits 2-4.
    pub const MPROP_SHIFT: u16 = 2;
    pub const MPROP_MASK: u16 = 0x7;

    // Method properties (`CV_methodprop_e`).
    pub const CV_MTVANILLA: u16 = 0x00;
    pub const CV_MTVIRTUAL: u16 = 0x01;
    pub const CV_MTSTATIC: u16 = 0x02;
    pub const CV_MTFRIEND: u16 = 0x03;
    pub const CV_MTINTRO: u16 = 0x04;
    pub const CV_MTPUREVIRT: u16 = 0x05;
    pub const CV_MTPUREINTRO: u16 = 0x06;

    /// Whether a method's attributes' property (`mprop`) introduces a
    /// virtual function (`CV_MTintro`, `CV_MTpureintro`): then its record
    /// holds its offset in the vtable.
    #[inline]
    pub fn introduces_virtual(attributes: u16) -> bool {
        matches!(
            (attributes >> MPROP_SHIFT) & MPROP_MASK,
            CV_MTINTRO | CV_MTPUREINTRO
        )
    }
}

#[allow(missing_docs)]
pub mod leaf;

/// `CV_prop_t`: properties of a user-defined type.
pub mod prop {
    pub const PACKED: u16 = 0x0001;
    pub const CTOR: u16 = 0x0002;
    pub const OVLOPS: u16 = 0x0004;
    pub const IS_NESTED: u16 = 0x0008;
    pub const CNESTED: u16 = 0x0010;
    pub const OPASSIGN: u16 = 0x0020;
    pub const OPCAST: u16 = 0x0040;
    pub const FWDREF: u16 = 0x0080;
    pub const SCOPED: u16 = 0x0100;
    pub const HAS_UNIQUE_NAME: u16 = 0x0200;
    pub const SEALED: u16 = 0x0400;
    pub const INTRINSIC: u16 = 0x2000;
}

/// A type or id record: its kind and the bytes after the kind.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TypeRecord<'a> {
    /// Its kind (`LF_*`).
    pub kind: u16,
    /// Its body: the bytes after its kind.
    pub data: &'a [u8],
}

/// The bytes of a GUID.
const GUID_SIZE: usize = 16;

/// The PDB an `LF_TYPESERVER2` record names (a `/Zi` object's
/// `.debug$T`): its GUID, its age, and its path.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TypeServer<'a> {
    /// The PDB's GUID.
    pub guid: [u8; GUID_SIZE],
    /// The PDB's age.
    pub age: u32,
    /// The path, up to its NUL.
    pub name: &'a [u8],
}

impl<'a> TypeRecord<'a> {
    /// The type server an `LF_TYPESERVER2` record names (`None` for
    /// another kind of record, or one too short): the one parser of the
    /// record.
    pub fn type_server(&self) -> Option<TypeServer<'a>> {
        if self.kind != leaf::LF_TYPESERVER2 {
            return None;
        }
        let mut r = self.reader();
        let guid = r.bytes(GUID_SIZE).ok()?.try_into().ok()?;
        let age = r.u32_le().ok()?;
        let rest = r.remaining();
        let name = &rest[..rest.iter().position(|&b| b == 0).unwrap_or(rest.len())];
        Some(TypeServer { guid, age, name })
    }

    /// Reads a length-prefixed record.
    pub fn read(r: &mut Reader<'a>) -> Result<Self> {
        let len = usize::from(r.u16_le()?);
        let body = r.bytes(len)?;
        let kind = u16::from_le_bytes([*body.first().unwrap_or(&0), *body.get(1).unwrap_or(&0)]);
        Ok(Self {
            kind,
            data: body.get(2..).unwrap_or(&[]),
        })
    }

    fn reader(&self) -> Reader<'a> {
        Reader::new(self.data)
    }

    /// The name of a record that has one (UDTs, ids, labels).
    pub fn name(&self) -> Option<&'a [u8]> {
        if let Some(udt) = self.udt() {
            return Some(udt.name);
        }
        let mut r = self.reader();
        match self.kind {
            leaf::LF_FUNC_ID => {
                // lfFuncId: scopeId, type, name.
                let (_scope, _ty) = (r.u32_le().ok()?, r.u32_le().ok()?);
                r.cstr().ok()
            }
            leaf::LF_MFUNC_ID => {
                // lfMFuncId: parentType, type, name.
                let (_parent, _ty) = (r.u32_le().ok()?, r.u32_le().ok()?);
                r.cstr().ok()
            }
            leaf::LF_STRING_ID => {
                // lfStringId: id, name.
                let _id = r.u32_le().ok()?;
                r.cstr().ok()
            }
            _ => None,
        }
    }

    /// The entries of an `LF_METHODLIST`: each overload's attributes and
    /// function type.
    pub fn method_list(&self) -> Vec<(u16, TypeIndex)> {
        let mut out = Vec::new();
        if self.kind != leaf::LF_METHODLIST {
            return out;
        }
        let mut r = self.reader();
        while let (Ok(attributes), Ok(_pad), Ok(ty)) =
            (r.u16_le(), r.u16_le(), read_type_index(&mut r))
        {
            out.push((attributes, ty));
            if field_attr::introduces_virtual(attributes) && r.u32_le().is_err() {
                break;
            }
        }
        out
    }

    /// Iterates over the members of an `LF_FIELDLIST`.
    pub fn fields(&self) -> FieldIter<'a> {
        FieldIter {
            r: if self.kind == leaf::LF_FIELDLIST {
                self.reader()
            } else {
                Reader::new(&[])
            },
        }
    }
}

/// Reads a type index (4 bytes).
fn read_type_index(r: &mut Reader<'_>) -> Result<TypeIndex> {
    r.u32_le().map(TypeIndex)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// No records: only simple types.
    struct Empty;

    impl TypeSource for Empty {
        fn record(&self, _: TypeIndex) -> Option<TypeRecord<'_>> {
            None
        }

        fn records(&self) -> Box<dyn Iterator<Item = (TypeIndex, TypeRecord<'_>)> + '_> {
            Box::new(std::iter::empty())
        }
    }

    #[test]
    fn simple_type_sizes() {
        let f = TypeFormatter { types: &Empty };
        let size = |ti: u32| f.size_of(TypeIndex(ti));
        // char, short, int, __int64, wchar_t, float, double, int128.
        assert_eq!(size(0x0070), Some(1));
        assert_eq!(size(0x0011), Some(2));
        assert_eq!(size(0x0074), Some(4));
        assert_eq!(size(0x0013), Some(8));
        assert_eq!(size(0x0071), Some(2));
        assert_eq!(size(0x0040), Some(4));
        assert_eq!(size(0x0041), Some(8));
        assert_eq!(size(0x0078), Some(16));
        // Pointers to int, by mode: near, far, huge, near32, far32,
        // near64, near128.
        for (mode, bytes) in [(1, 2), (2, 4), (3, 4), (4, 4), (5, 6), (6, 8), (7, 16)] {
            assert_eq!(size(0x0074 | (mode << 8)), Some(bytes), "mode {mode}");
        }
        // void* (32- and 64-bit).
        assert_eq!(size(0x0403), Some(4));
        assert_eq!(size(0x0603), Some(8));
        // void, no type, and invalid modes have no size.
        assert_eq!(size(0x0003), None);
        assert_eq!(size(0x0000), None);
        assert_eq!(size(0x0874), None);
        // A record that isn't there.
        assert_eq!(size(0x1000), None);
    }
}

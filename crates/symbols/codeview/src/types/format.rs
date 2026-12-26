//! Types' names, as C++ writes them, and their sizes.

use turbonop_core::Reader;

use super::*;

/// The name of a built-in (simple) type.
pub fn simple_type_name(ti: TypeIndex) -> String {
    use simple::*;
    if !is_valid(ti.0) {
        return "<unknown simple type>".to_string();
    }
    let base = match kind(ti.0) {
        T_NOTYPE => "<no type>",
        T_VOID => "void",
        T_HRESULT => "HRESULT",
        T_CHAR => "signed char",
        T_UCHAR => "unsigned char",
        T_INT1 => "__int8",
        T_UINT1 => "unsigned __int8",
        T_RCHAR => "char",
        T_WCHAR => "wchar_t",
        T_CHAR16 => "char16_t",
        T_CHAR32 => "char32_t",
        T_CHAR8 => "char8_t",
        T_SHORT => "short",
        T_USHORT => "unsigned short",
        T_INT2 => "__int16",
        T_UINT2 => "unsigned __int16",
        T_LONG => "long",
        T_ULONG => "unsigned long",
        T_INT4 => "int",
        T_UINT4 => "unsigned int",
        T_QUAD => "__int64",
        T_UQUAD => "unsigned __int64",
        T_INT8 => "__int64",
        T_UINT8 => "unsigned __int64",
        T_OCT => "__int128",
        T_UOCT => "unsigned __int128",
        T_INT16 => "__int128",
        T_UINT16 => "unsigned __int128",
        T_REAL16 => "_Float16",
        T_REAL32 => "float",
        T_REAL64 => "double",
        T_REAL80 => "long double",
        T_REAL128 => "__float128",
        T_BOOL08 => "bool",
        T_BOOL16 => "__bool16",
        T_BOOL32 => "__bool32",
        T_BOOL64 => "__bool64",
        T_CPLX32 => "_Complex float",
        T_CPLX64 => "_Complex double",
        // (cvinfo.h names 0x60 `T_BIT`.)
        T_BIT => "std::nullptr_t",
        _ => "<unknown simple type>",
    };
    if mode(ti.0) == CV_TM_DIRECT {
        base.to_string()
    } else {
        format!("{base}*")
    }
}

/// How deeply the formatter follows nested types before writing `...`.
const MAX_DEPTH: u32 = 20;

/// Formats type indexes as C++-style names, looking up records in a type
/// stream.
pub struct TypeFormatter<'t> {
    /// Where the records come from.
    pub types: &'t dyn TypeSource,
}

impl TypeFormatter<'_> {
    /// The C++-style name of type `ti`.
    pub fn name(&self, ti: TypeIndex) -> String {
        let mut out = String::new();
        self.write(ti, &mut out, 0);
        out
    }

    fn write(&self, ti: TypeIndex, out: &mut String, depth: u32) {
        // A name has a length past which it stops (a hostile procedure type
        // whose arguments name it again would otherwise take time
        // exponential in the depth: every visit writes something, so the
        // length bounds the work).
        if out.len() > MAX_NAME_LEN {
            if !out.ends_with("...") {
                out.push_str("...");
            }
            return;
        }
        if ti.is_simple() {
            out.push_str(&simple_type_name(ti));
            return;
        }
        if depth > MAX_DEPTH {
            out.push_str("...");
            return;
        }
        let Some(record) = self.types.record(ti) else {
            out.push_str(&format!("<type {:#x}>", ti.0));
            return;
        };
        let mut r = Reader::new(record.data);
        match record.kind {
            k if leaf::is_class(k) || leaf::is_union(k) || k == leaf::LF_ENUM => {
                if let Some(udt) = record.udt() {
                    out.push_str(&String::from_utf8_lossy(udt.name));
                }
            }
            leaf::LF_MODIFIER => {
                let (Ok(base), Ok(modifiers)) = (read_type_index(&mut r), r.u16_le()) else {
                    return;
                };
                if modifiers & modifier::MOD_CONST != 0 {
                    out.push_str("const ");
                }
                if modifiers & modifier::MOD_VOLATILE != 0 {
                    out.push_str("volatile ");
                }
                if modifiers & modifier::MOD_UNALIGNED != 0 {
                    out.push_str("__unaligned ");
                }
                self.write(base, out, depth + 1);
            }
            leaf::LF_POINTER => {
                let (Ok(base), Ok(attributes)) = (read_type_index(&mut r), r.u32_le()) else {
                    return;
                };
                self.write(base, out, depth + 1);
                use pointer::*;
                out.push_str(match (attributes >> PTRMODE_SHIFT) & PTRMODE_MASK {
                    CV_PTR_MODE_LVREF => " &",
                    CV_PTR_MODE_PMEM | CV_PTR_MODE_PMFUNC => " ::*",
                    CV_PTR_MODE_RVREF => " &&",
                    _ => " *",
                });
                if attributes & ISCONST != 0 {
                    out.push_str(" const");
                }
                if attributes & ISVOLATILE != 0 {
                    out.push_str(" volatile");
                }
            }
            leaf::LF_ARRAY => {
                let (Ok(element), Ok(_index), Ok(size)) = (
                    read_type_index(&mut r),
                    read_type_index(&mut r),
                    read_numeric(&mut r),
                ) else {
                    return;
                };
                self.write(element, out, depth + 1);
                let element_size = self.size_of(element);
                match element_size {
                    Some(n) if n > 0 => out.push_str(&format!("[{}]", size.as_u64() / n)),
                    _ => out.push_str("[]"),
                }
            }
            leaf::LF_PROCEDURE => {
                let (
                    Ok(return_type),
                    Ok(_calling_convention),
                    Ok(_attributes),
                    Ok(_count),
                    Ok(args),
                ) = (
                    read_type_index(&mut r),
                    r.u8(),
                    r.u8(),
                    r.u16_le(),
                    read_type_index(&mut r),
                )
                else {
                    return;
                };
                self.write(return_type, out, depth + 1);
                out.push_str(" (");
                self.write_args(args, out, depth);
                out.push(')');
            }
            leaf::LF_MFUNCTION => {
                let (
                    Ok(return_type),
                    Ok(class),
                    Ok(_this),
                    Ok(_calling_convention),
                    Ok(_attributes),
                    Ok(_count),
                    Ok(args),
                ) = (
                    read_type_index(&mut r),
                    read_type_index(&mut r),
                    read_type_index(&mut r),
                    r.u8(),
                    r.u8(),
                    r.u16_le(),
                    read_type_index(&mut r),
                )
                else {
                    return;
                };
                self.write(return_type, out, depth + 1);
                out.push_str(" (");
                self.write(class, out, depth + 1);
                out.push_str("::*)(");
                self.write_args(args, out, depth);
                out.push(')');
            }
            leaf::LF_BITFIELD => {
                let (Ok(base), Ok(len), Ok(pos)) = (read_type_index(&mut r), r.u8(), r.u8()) else {
                    return;
                };
                self.write(base, out, depth + 1);
                out.push_str(&format!(" : {len} (at bit {pos})"));
            }
            leaf::LF_ARGLIST => self.write_args(ti, out, depth),
            other => out.push_str(leaf::name(other)),
        }
    }

    fn write_args(&self, args: TypeIndex, out: &mut String, depth: u32) {
        let Some(record) = self.types.record(args) else {
            return;
        };
        let mut r = Reader::new(record.data);
        let Ok(count) = r.u32_le() else { return };
        for i in 0..count {
            let Ok(argument) = read_type_index(&mut r) else {
                return;
            };
            if i > 0 {
                out.push_str(", ");
            }
            self.write(argument, out, depth + 1);
        }
    }

    /// The size in bytes of a type, if known: that of a class with no
    /// definition here isn't, and 0 is that of a type that takes no room
    /// (Rust's `()`, C's empty structures and arrays of no length). (Modifiers and enums are
    /// followed to what they name, at most [`MAX_CHAIN`] deep: a hostile
    /// record can name itself.)
    pub fn size_of(&self, mut ti: TypeIndex) -> Option<u64> {
        for _ in 0..MAX_CHAIN {
            match self.size_step(ti)? {
                Step::Size(n) => return Some(n),
                Step::Follow(next) => ti = next,
            }
        }
        None
    }

    fn size_step(&self, ti: TypeIndex) -> Option<Step> {
        if ti.is_simple() {
            // Simple pointer types: the mode gives the pointer's size.
            use simple::*;
            if !is_valid(ti.0) {
                return None;
            }
            match mode(ti.0) {
                CV_TM_DIRECT => {}
                CV_TM_NPTR => return Some(Step::Size(2)), // 16-bit
                CV_TM_FPTR | CV_TM_HPTR => return Some(Step::Size(4)), // 16:16
                CV_TM_NPTR32 => return Some(Step::Size(4)),
                CV_TM_FPTR32 => return Some(Step::Size(6)), // 16:32
                CV_TM_NPTR64 => return Some(Step::Size(8)),
                CV_TM_NPTR128 => return Some(Step::Size(16)),
                _ => return None,
            }
            return Some(Step::Size(match kind(ti.0) {
                T_CHAR | T_UCHAR | T_INT1 | T_UINT1 | T_RCHAR | T_BOOL08 | T_CHAR8 => 1,
                T_SHORT | T_USHORT | T_INT2 | T_UINT2 | T_WCHAR | T_CHAR16 | T_REAL16
                | T_BOOL16 => 2,
                T_LONG | T_ULONG | T_INT4 | T_UINT4 | T_REAL32 | T_CHAR32 | T_BOOL32
                | T_HRESULT => 4,
                T_QUAD | T_UQUAD | T_INT8 | T_UINT8 | T_REAL64 | T_BOOL64 | T_CPLX32 => 8,
                T_REAL80 => 10,
                T_OCT | T_UOCT | T_INT16 | T_UINT16 | T_REAL128 | T_CPLX64 => 16,
                _ => return None,
            }));
        }
        let ti = self.types.resolve_forward(ti);
        let record = self.types.record(ti)?;
        let mut r = Reader::new(record.data);
        match record.kind {
            // (A forward reference says 0; a definition that does is of a
            // type that takes no room.)
            k if leaf::is_class(k) || leaf::is_union(k) => record
                .udt()
                .filter(|udt| !udt.is_forward_ref())
                .map(|udt| Step::Size(udt.size)),
            leaf::LF_ENUM => Some(Step::Follow(record.udt()?.underlying)),
            leaf::LF_MODIFIER => Some(Step::Follow(read_type_index(&mut r).ok()?)),
            leaf::LF_POINTER => {
                let _ = read_type_index(&mut r).ok()?;
                let attributes = r.u32_le().ok()?;
                Some(Step::Size(u64::from(
                    (attributes >> pointer::SIZE_SHIFT) & pointer::SIZE_MASK,
                )))
            }
            leaf::LF_ARRAY => {
                // lfArray: elemtype, idxtype, then the size.
                let (_elem, _index) =
                    (read_type_index(&mut r).ok()?, read_type_index(&mut r).ok()?);
                Some(Step::Size(read_numeric(&mut r).ok()?.as_u64()))
            }
            _ => None,
        }
    }
}

/// The longest a type's name grows before [`TypeFormatter::name`] stops
/// it with `...`.
pub const MAX_NAME_LEN: usize = 4096;

/// How many modifiers (or enums) [`TypeFormatter::size_of`] follows.
pub const MAX_CHAIN: usize = 64;

/// One step of finding a size: the size, or a type to look at next.
enum Step {
    Size(u64),
    Follow(TypeIndex),
}

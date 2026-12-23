//! What tags, attributes, and operations are, for a comparison: which are
//! types, which say only how the debug information is laid out, which are
//! DWARF 5's under another name; and what they are called.

use turbonop_dwarf::consts::*;
use turbonop_dwarf::{Attr, spelling};

/// Whether an entry of `tag` is a type with a name of its own to know it
/// by, if it has one.
pub(super) fn is_type(tag: u16) -> bool {
    matches!(
        tag,
        DW_TAG_STRUCTURE_TYPE
            | DW_TAG_CLASS_TYPE
            | DW_TAG_UNION_TYPE
            | DW_TAG_INTERFACE_TYPE
            | DW_TAG_ENUMERATION_TYPE
            | DW_TAG_TYPEDEF
            | DW_TAG_TEMPLATE_ALIAS
            | DW_TAG_BASE_TYPE
            | DW_TAG_UNSPECIFIED_TYPE
    )
}

/// Whether an entry of `tag` only says what another type is like (a
/// pointer to it, an array of it): part of whatever refers to it.
pub(super) fn is_derived_type(tag: u16) -> bool {
    matches!(
        tag,
        DW_TAG_ARRAY_TYPE
            | DW_TAG_POINTER_TYPE
            | DW_TAG_REFERENCE_TYPE
            | DW_TAG_RVALUE_REFERENCE_TYPE
            | DW_TAG_STRING_TYPE
            | DW_TAG_SUBROUTINE_TYPE
            | DW_TAG_PTR_TO_MEMBER_TYPE
            | DW_TAG_SET_TYPE
            | DW_TAG_SUBRANGE_TYPE
            | DW_TAG_GENERIC_SUBRANGE
            | DW_TAG_CONST_TYPE
            | DW_TAG_VOLATILE_TYPE
            | DW_TAG_RESTRICT_TYPE
            | DW_TAG_ATOMIC_TYPE
            | DW_TAG_IMMUTABLE_TYPE
            | DW_TAG_PACKED_TYPE
            | DW_TAG_SHARED_TYPE
            | DW_TAG_FILE_TYPE
            | DW_TAG_THROWN_TYPE
            | DW_TAG_COARRAY_TYPE
            | DW_TAG_DYNAMIC_TYPE
            | DW_TAG_LLVM_PTRAUTH_TYPE
    )
}

pub(super) fn is_unit(tag: u16) -> bool {
    matches!(
        tag,
        DW_TAG_COMPILE_UNIT | DW_TAG_PARTIAL_UNIT | DW_TAG_TYPE_UNIT | DW_TAG_SKELETON_UNIT
    )
}

/// Whether the names in an entry of `tag` are in its own.
pub(super) fn is_scope(tag: u16) -> bool {
    is_type(tag) || matches!(tag, DW_TAG_NAMESPACE | DW_TAG_MODULE | DW_TAG_SUBPROGRAM)
}

pub(super) fn has(attrs: &[Attr<'_>], name: u16) -> bool {
    attrs.iter().any(|a| a.name == name)
}

/// Whether attribute `name`'s value is an expression, where its form
/// doesn't say so (before DWARF 4), or a list of them.
pub(super) fn is_location(name: u16) -> bool {
    matches!(
        name,
        DW_AT_LOCATION
            | DW_AT_FRAME_BASE
            | DW_AT_DATA_MEMBER_LOCATION
            | DW_AT_VTABLE_ELEM_LOCATION
            | DW_AT_RETURN_ADDR
            | DW_AT_STATIC_LINK
            | DW_AT_USE_LOCATION
            | DW_AT_SEGMENT
            | DW_AT_STRING_LENGTH
            | DW_AT_DATA_LOCATION
            | DW_AT_CALL_VALUE
            | DW_AT_CALL_TARGET
            | DW_AT_CALL_TARGET_CLOBBERED
            | DW_AT_CALL_DATA_LOCATION
            | DW_AT_CALL_DATA_VALUE
            | DW_AT_GNU_CALL_SITE_VALUE
            | DW_AT_GNU_CALL_SITE_DATA_VALUE
            | DW_AT_GNU_CALL_SITE_TARGET
    )
}

/// Whether attribute `name` says only how the debug information is laid
/// out (where a table starts, what is next), or names another section's
/// contents.
pub(super) fn is_layout(name: u16) -> bool {
    matches!(
        name,
        DW_AT_SIBLING
            | DW_AT_STMT_LIST
            | DW_AT_STR_OFFSETS_BASE
            | DW_AT_ADDR_BASE
            | DW_AT_RNGLISTS_BASE
            | DW_AT_LOCLISTS_BASE
            | DW_AT_DWO_NAME
            | DW_AT_GNU_DWO_NAME
            | DW_AT_GNU_DWO_ID
            | DW_AT_GNU_RANGES_BASE
            | DW_AT_GNU_ADDR_BASE
            | DW_AT_GNU_PUBNAMES
            | DW_AT_GNU_PUBTYPES
            | DW_AT_GNU_LOCVIEWS
            | DW_AT_GNU_ENTRY_VIEW
            | DW_AT_MACRO_INFO
            | DW_AT_MACROS
            | DW_AT_GNU_MACROS
    )
}

/// `tag` as DWARF 5 has it: GNU's before it are the same.
pub(super) fn standard_tag(tag: u16) -> u16 {
    match tag {
        DW_TAG_GNU_CALL_SITE => DW_TAG_CALL_SITE,
        DW_TAG_GNU_CALL_SITE_PARAMETER => DW_TAG_CALL_SITE_PARAMETER,
        t => t,
    }
}

/// Attribute `name`, of an entry of `tag`, as DWARF 5 has it.
pub(super) fn standard_attribute(tag: u16, name: u16) -> u16 {
    match name {
        DW_AT_MIPS_LINKAGE_NAME => DW_AT_LINKAGE_NAME,
        DW_AT_ABSTRACT_ORIGIN if tag == DW_TAG_GNU_CALL_SITE => DW_AT_CALL_ORIGIN,
        DW_AT_LOW_PC if tag == DW_TAG_GNU_CALL_SITE => DW_AT_CALL_RETURN_PC,
        DW_AT_GNU_CALL_SITE_VALUE => DW_AT_CALL_VALUE,
        DW_AT_GNU_CALL_SITE_DATA_VALUE => DW_AT_CALL_DATA_VALUE,
        DW_AT_GNU_CALL_SITE_TARGET => DW_AT_CALL_TARGET,
        DW_AT_GNU_TAIL_CALL => DW_AT_CALL_TAIL_CALL,
        DW_AT_GNU_ALL_CALL_SITES => DW_AT_CALL_ALL_CALLS,
        DW_AT_GNU_ALL_TAIL_CALL_SITES => DW_AT_CALL_ALL_TAIL_CALLS,
        n => n,
    }
}

/// Operation `code` as it is without a table: an address, or a constant,
/// is what it is whether it is in the expression or in `.debug_addr`.
pub(super) fn standard_operation(code: u8) -> u8 {
    match code {
        DW_OP_ADDRX | DW_OP_GNU_ADDR_INDEX => DW_OP_ADDR,
        DW_OP_CONSTX | DW_OP_GNU_CONST_INDEX => DW_OP_CONST8U,
        DW_OP_GNU_ENTRY_VALUE => DW_OP_ENTRY_VALUE,
        DW_OP_GNU_PUSH_TLS_ADDRESS => DW_OP_FORM_TLS_ADDRESS,
        c => c,
    }
}

/// `name`, a Rust linkage name, demangled: without the hashes of the crates
/// in it. None if it isn't one.
pub(super) fn rust_name(name: &[u8]) -> Option<String> {
    let name = std::str::from_utf8(name).ok()?;
    let mut out = String::new();
    (turbonop_demangle::rust::is_rust(name)
        && turbonop_demangle::rust::demangle_into(name, &mut out))
    .then_some(out)
}

/// A unit's name without the hash of its crate, which rustc puts in it
/// (`src/lib.rs/@/shop.bcee328c795b6812-cgu.00`).
pub(super) fn without_build_hash(name: &str) -> std::borrow::Cow<'_, str> {
    if let Some((path, unit)) = name.split_once("/@/")
        && let Some((krate, rest)) = unit.split_once('.')
        && let Some((hash, number)) = rest.split_once('-')
        && hash.len() == 16
        && hash.bytes().all(|b| b.is_ascii_hexdigit())
    {
        return format!("{path}/@/{krate}-{number}").into();
    }
    name.into()
}

pub(super) fn hex(b: &[u8]) -> String {
    let mut s = String::new();
    for x in b.iter().take(16) {
        s.push_str(&format!("{x:02x}"));
    }
    if b.len() > 16 {
        s.push_str(&format!("... ({} bytes)", b.len()));
    }
    s
}

/// `parts`, the first few, and how many more there are.
pub(super) fn listed(parts: impl Iterator<Item = String>) -> String {
    const SHOWN: usize = 4;
    let all: Vec<String> = parts.collect();
    let mut s = all[..all.len().min(SHOWN)].join("; ");
    if all.len() > SHOWN {
        s.push_str(&format!("; and {} more", all.len() - SHOWN));
    }
    if s.is_empty() {
        s.push_str("none");
    }
    s
}

/// A constant's name as words (`DW_TAG_lexical_block`: `lexical block`).
pub(super) fn spelled(name: Option<&'static str>, prefix: &str, value: u64) -> String {
    name.map_or_else(
        || format!("{prefix}{value:#x}"),
        |n| n.strip_prefix(prefix).unwrap_or(n).replace('_', " "),
    )
}

/// What attribute `name` is called.
pub(super) fn attribute_name(name: u16) -> String {
    match name {
        DW_AT_HIGH_PC | DW_AT_BYTE_SIZE => "size".into(),
        DW_AT_DATA_MEMBER_LOCATION => "offset".into(),
        DW_AT_CONST_VALUE => "value".into(),
        n => spelled(spelling::attribute(n.into()), "DW_AT_", n.into()),
    }
}

/// `v`, attribute `name`'s number.
pub(super) fn number(name: u16, v: u64) -> String {
    let word = match name {
        DW_AT_LANGUAGE => spelling::language(v),
        DW_AT_ENCODING => spelling::encoding(v),
        DW_AT_ACCESSIBILITY => spelling::accessibility(v),
        DW_AT_VIRTUALITY => spelling::virtuality(v),
        DW_AT_INLINE => spelling::inline(v),
        DW_AT_CALLING_CONVENTION => spelling::calling_convention(v),
        _ => None,
    };
    word.map_or_else(|| v.cast_signed().to_string(), str::to_owned)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rusts_names_without_their_crates_hashes() {
        assert_eq!(
            without_build_hash("src/lib.rs/@/shop.bcee328c795b6812-cgu.03"),
            "src/lib.rs/@/shop-cgu.03"
        );
        for other in [
            "shop.cpp",
            "a/@/b",
            "a/@/b.c-d",
            "a/@/b.zcee328c795b6812-cgu.0",
        ] {
            assert_eq!(without_build_hash(other), other);
        }
        let v0 = |hash: &str| rust_name(format!("_RNvCs{hash}_4shop3buy").as_bytes());
        assert_eq!(v0("aaaaaaaaaaa").as_deref(), Some("shop::buy"));
        assert_eq!(v0("aaaaaaaaaaa"), v0("bbbbbbbbbbb"));
        let legacy = |hash: &str| rust_name(format!("_ZN4shop3buy17h{hash}E").as_bytes());
        assert_eq!(legacy("0123456789abcdef").as_deref(), Some("shop::buy"));
        assert_eq!(legacy("0123456789abcdef"), legacy("fedcba9876543210"));
        // C++'s stay whole.
        assert_eq!(rust_name(b"_ZN4shop3buyEv"), None);
    }
}

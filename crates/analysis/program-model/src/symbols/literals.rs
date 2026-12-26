//! String literals: their names, and their lengths.

use turbonop_debuginfo::{DebugInfo, Symbol as DebugSymbol};
use turbonop_image::{AnyImage, ImageView};

/// How a string literal's name starts.
pub(super) const LITERAL: &str = "`string': ";

/// The name of the string literal the unnamed variable `s` is (clang
/// describes each literal it puts in the image as one), if it is an array
/// of characters.
pub(super) fn literal(
    image: &AnyImage<'_>,
    debug: &DebugInfo<'_>,
    s: &DebugSymbol,
) -> Option<String> {
    use turbonop_debuginfo::{BasicType, TypeRef, TypeShape};
    let TypeShape::Array { element, .. } = debug.type_shape(TypeRef(s.type_index)) else {
        return None;
    };
    let mut shape = debug.type_shape(element);
    if let TypeShape::Modified { base, .. } = shape {
        shape = debug.type_shape(base);
    }
    let TypeShape::Basic { kind, size } = shape else {
        return None;
    };
    let text = matches!(
        kind,
        BasicType::Char
            | BasicType::Char8
            | BasicType::Char16
            | BasicType::Char32
            | BasicType::WideChar
    );
    let bytes = image.bytes_at(s.addr, s.size?)?;
    text.then(|| literal_name(bytes, size))
}

/// The name of the string literal of `bytes`, its characters each `width`
/// bytes: `` `string': "text" ``, up to its terminator.
pub(crate) fn literal_name(bytes: &[u8], width: u64) -> String {
    let text = match width {
        2 => {
            let units: Vec<u16> = bytes
                .as_chunks::<2>()
                .0
                .iter()
                .map(|c| u16::from_le_bytes(*c))
                .take_while(|&u| u != 0)
                .collect();
            String::from_utf16_lossy(&units)
        }
        4 => bytes
            .as_chunks::<4>()
            .0
            .iter()
            .map(|c| u32::from_le_bytes(*c))
            .take_while(|&u| u != 0)
            .map(|u| char::from_u32(u).unwrap_or(char::REPLACEMENT_CHARACTER))
            .collect(),
        _ => {
            let end = bytes.iter().position(|&b| b == 0).unwrap_or(bytes.len());
            String::from_utf8_lossy(&bytes[..end]).into_owned()
        }
    };
    let escaped = text
        .replace('\n', "\\n")
        .replace('\r', "\\r")
        .replace('\t', "\\t");
    let wide = if width > 1 { "L" } else { "" };
    format!("{LITERAL}{wide}\"{escaped}\"")
}

/// A string literal's name as SizeBench shows it: `` `string': "text" ``
/// (`L"text"` for wide strings), with newlines, returns, and tabs escaped.
/// Its contents are read from the image; `None` if they can't be.
pub fn string_name(image: &AnyImage<'_>, addr: u64, size: u64, decorated: &str) -> Option<String> {
    let bytes = image.bytes_at(addr, size)?;
    let wide = decorated.starts_with("??_C@_1");
    Some(literal_name(bytes, if wide { 2 } else { 1 }))
}

/// The length in bytes of a string literal from its decorated name,
/// `??_C@_<width><length>@...`: the length is a decorated number (a digit
/// `d` for d + 1, or hex digits written `A`-`P` ending in `@`).
pub fn string_literal_length(name: &str) -> Option<u64> {
    let rest = name.strip_prefix("??_C@_")?;
    let mut chars = rest.bytes();
    let _width = chars.next().filter(|c| matches!(c, b'0' | b'1'))?;
    match chars.next()? {
        d @ b'0'..=b'9' => Some(u64::from(d - b'0') + 1),
        first @ b'A'..=b'P' => {
            let mut value = u64::from(first - b'A');
            for c in chars {
                match c {
                    b'A'..=b'P' => value = value.checked_mul(16)? + u64::from(c - b'A'),
                    b'@' => return Some(value),
                    _ => return None,
                }
            }
            None
        }
        _ => None,
    }
}

/// A Mach-O image's C strings, each a literal of its own in a section of
/// nothing else (its debug information leaves them out): where each is, and
/// its bytes, its terminator too.
pub(super) fn c_strings<'d>(image: &AnyImage<'d>) -> impl Iterator<Item = (u64, &'d [u8])> {
    let strings = u32::from(turbonop_macho::SectionType::CSTRING_LITERALS.0);
    let sections = image
        .sections()
        .iter()
        .filter(move |s| image.macho().is_some() && s.raw_flags & 0xFF == strings);
    sections.flat_map(|s| {
        let bytes = image.bytes_at(s.address, s.vm_size).unwrap_or_default();
        let mut at = s.address;
        bytes.split_inclusive(|&b| b == 0).map(move |text| {
            let start = at;
            at = at.saturating_add(text.len() as u64);
            (start, text)
        })
    })
}

// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
// Follows the LLVM Project's demangler (see LICENSE-LLVM at the crate root).

//! The legacy mangling (`_ZN5crate4name17h0123456789abcdefE`): Itanium's in
//! shape.

use alloc::string::String;
use alloc::vec::Vec;

/// The elements of a legacy name (the hash dropped) and what follows its
/// `E` (a `.llvm.` or other suffix), if it is one.
pub(super) fn elements(name: &str) -> Option<(Vec<&str>, &str)> {
    // LLVM's `.llvm.<hash>` (rustc-demangle drops it).
    let name = match name.find(".llvm.") {
        Some(i)
            if name[i + 6..]
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'A'..=b'F').contains(&b) || b == b'@') =>
        {
            &name[..i]
        }
        _ => name,
    };
    let inner = name
        .strip_prefix("_ZN")
        .or_else(|| name.strip_prefix("__ZN"))
        .or_else(|| name.strip_prefix("ZN"))?;
    if !inner.is_ascii() {
        return None;
    }
    let mut elements = alloc::vec::Vec::new();
    let mut rest = inner;
    while !rest.starts_with('E') {
        let digits = rest.bytes().take_while(u8::is_ascii_digit).count();
        if digits == 0 || (digits > 1 && rest.starts_with('0')) {
            return None;
        }
        let len: usize = rest[..digits].parse().ok()?;
        rest = &rest[digits..];
        let element = rest.get(..len)?;
        rest = &rest[len..];
        elements.push(element);
    }
    let suffix = &rest[1..];
    if !(suffix.is_empty() || suffix.starts_with('.')) {
        return None;
    }
    let hash = elements.pop()?;
    let is_hash = hash.len() == 17
        && hash.starts_with('h')
        && hash[1..]
            .bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase());
    if !is_hash || elements.is_empty() {
        return None;
    }
    Some((elements, suffix))
}

pub(super) fn demangle(elements: Vec<&str>, suffix: &str, out: &mut String) -> bool {
    for (i, element) in elements.iter().enumerate() {
        if i > 0 {
            out.push_str("::");
        }
        // `_$` marks an element that starts with an escape: drop the `_`.
        let mut rest = if element.starts_with("_$") {
            &element[1..]
        } else {
            element
        };
        while !rest.is_empty() {
            if let Some(after) = rest.strip_prefix("..") {
                out.push_str("::");
                rest = after;
            } else if let Some(after) = rest.strip_prefix('.') {
                out.push('.');
                rest = after;
            } else if rest.starts_with('$') {
                let Some(end) = rest[1..].find('$') else {
                    break;
                };
                let escape = &rest[1..=end];
                let c = match escape {
                    "SP" => '@',
                    "BP" => '*',
                    "RF" => '&',
                    "LT" => '<',
                    "GT" => '>',
                    "LP" => '(',
                    "RP" => ')',
                    "C" => ',',
                    _ => {
                        let code = escape
                            .strip_prefix('u')
                            .filter(|d| {
                                d.bytes()
                                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
                            })
                            .and_then(|d| u32::from_str_radix(d, 16).ok())
                            .and_then(char::from_u32)
                            .filter(|c| !c.is_control());
                        match code {
                            Some(c) => c,
                            None => break,
                        }
                    }
                };
                out.push(c);
                rest = &rest[end + 2..];
            } else if let Some(i) = rest.find(['$', '.']) {
                out.push_str(&rest[..i]);
                rest = &rest[i..];
            } else {
                break;
            }
        }
        out.push_str(rest);
    }
    out.push_str(suffix);
    true
}

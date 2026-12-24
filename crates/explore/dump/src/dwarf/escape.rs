//! Bytes and strings, as text.

use super::*;

/// A block's bytes: `<0x02> 01 02`.
pub(super) fn block(b: &[u8]) -> String {
    let mut s = format!("<0x{:02x}>", b.len());
    for x in b {
        let _ = write!(s, " {x:02x}");
    }
    s
}

pub(super) fn lossy(b: &[u8]) -> String {
    String::from_utf8_lossy(b).into_owned()
}

/// A string as LLVM's `write_escaped` writes it (as llvm-dwarfdump shows
/// string attributes): backslash, tab, newline, and quote escaped,
/// printable ASCII as it is, and every other byte in octal (`\303\251`).
pub(super) fn llvm_escaped(b: &[u8]) -> String {
    let mut s = String::with_capacity(b.len());
    llvm_escaped_into(&mut s, b);
    s
}

/// [`llvm_escaped`], written to `s`.
pub(super) fn llvm_escaped_into(s: &mut String, b: &[u8]) {
    for &c in b {
        match c {
            b'\\' => s.push_str("\\\\"),
            b'\t' => s.push_str("\\t"),
            b'\n' => s.push_str("\\n"),
            b'"' => s.push_str("\\\""),
            0x20..=0x7E => s.push(char::from(c)),
            _ => {
                let _ = write!(s, "\\{c:03o}");
            }
        }
    }
}

/// Text as our own sections (`-lines`, `-frames`) quote it: printable
/// text as it is, the rest escaped.
pub(super) fn escape(b: &[u8]) -> String {
    let text = String::from_utf8_lossy(b);
    let mut s = String::with_capacity(text.len());
    for c in text.chars() {
        match c {
            '"' => s.push_str("\\\""),
            '\n' => s.push_str("\\n"),
            '\t' => s.push_str("\\t"),
            c if (c as u32) < 0x20 || c == '\u{7f}' => {
                let _ = write!(s, "\\x{:02x}", c as u32);
            }
            c => s.push(c),
        }
    }
    s
}

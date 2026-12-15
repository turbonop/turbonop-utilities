//! Bytes from input files (names and header fields) as text.

/// `bytes` as text, with what isn't UTF-8 replaced by U+FFFD.
pub fn text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

/// An archive header field without the spaces that pad it on the right.
pub fn trim_trailing_spaces(field: &[u8]) -> &[u8] {
    let end = field.iter().rposition(|&b| b != b' ').map_or(0, |p| p + 1);
    &field[..end]
}

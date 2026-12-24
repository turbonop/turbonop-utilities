//! Text in bytes nothing describes: what a stripped image's data says.
//!
//! What is found is recognized, not recorded: enough characters, one after
//! another, that are text's. (Rust's literals have no terminator: those
//! next to each other in the image read as one.)

/// How a [`Text`]'s characters are stored.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Encoding {
    /// ASCII, or UTF-8.
    Utf8,
    /// UTF-16 (little-endian), of ASCII's characters.
    Utf16,
}

impl Encoding {
    /// Its name, as an answer has it.
    pub fn name(self) -> &'static str {
        match self {
            Encoding::Utf8 => "utf-8",
            Encoding::Utf16 => "utf-16",
        }
    }
}

/// Text found in bytes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Text {
    /// Where it begins, from the bytes' start.
    pub offset: usize,
    /// Its bytes, its terminator (if it has one) among them.
    pub size: usize,
    /// How it is stored.
    pub encoding: Encoding,
    /// Whether a NUL ends it.
    pub terminated: bool,
    /// It, without its terminator.
    pub text: String,
}

/// The fewest characters that are taken for text.
const FEWEST: usize = 4;

/// The text in `bytes`, in order.
pub fn all(bytes: &[u8]) -> Vec<Text> {
    let mut out = Vec::new();
    let mut at = 0;
    while at < bytes.len() {
        match starting(bytes, at) {
            Ok(text) => {
                at = text.offset + text.size;
                out.push(text);
            }
            Err(next) => at = next,
        }
    }
    out
}

/// The text `bytes` begin with, if they do.
pub fn first(bytes: &[u8]) -> Option<Text> {
    starting(bytes, 0).ok()
}

/// The text that begins at `at`; or, if none does, where one may next.
fn starting(bytes: &[u8], at: usize) -> Result<Text, usize> {
    let rest = &bytes[at..];
    let units = rest
        .as_chunks::<2>()
        .0
        .iter()
        .take_while(|u| u[1] == 0 && is_ascii_text(u[0]))
        .count();
    if units >= FEWEST {
        let terminated = rest.get(2 * units..2 * units + 2) == Some(&[0, 0]);
        return Ok(Text {
            offset: at,
            size: 2 * (units + usize::from(terminated)),
            encoding: Encoding::Utf16,
            terminated,
            text: rest[..2 * units]
                .iter()
                .step_by(2)
                .map(|&b| char::from(b))
                .collect(),
        });
    }
    let mut length = 0;
    let mut characters = 0;
    while let Some(n) = character(&rest[length..]) {
        length += n;
        characters += 1;
    }
    if characters < FEWEST {
        // (Within a shorter run, no longer one starts: but its last byte
        // may be UTF-16's first.)
        return Err(at + length.saturating_sub(1).max(1));
    }
    let terminated = rest.get(length) == Some(&0);
    Ok(Text {
        offset: at,
        size: length + usize::from(terminated),
        encoding: Encoding::Utf8,
        terminated,
        text: String::from_utf8_lossy(&rest[..length]).into_owned(),
    })
}

/// Whether `b` is a character of text: printed, or a tab or a line's end.
fn is_ascii_text(b: u8) -> bool {
    matches!(b, b' '..=b'~' | b'\t' | b'\n' | b'\r')
}

/// The bytes of the character of text `bytes` begin with, if they do.
fn character(bytes: &[u8]) -> Option<usize> {
    let &first = bytes.first()?;
    if first.is_ascii() {
        return is_ascii_text(first).then_some(1);
    }
    let length = match first {
        0xC2..=0xDF => 2,
        0xE0..=0xEF => 3,
        0xF0..=0xF4 => 4,
        _ => return None,
    };
    let text = std::str::from_utf8(bytes.get(..length)?).ok()?;
    let c = text.chars().next()?;
    // (Not a control character, nor one for private use.)
    let printed = !c.is_control() && !('\u{E000}'..='\u{F8FF}').contains(&c);
    printed.then_some(length)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn found(bytes: &[u8]) -> Vec<(usize, usize, bool, String)> {
        let all = all(bytes).into_iter();
        all.map(|t| (t.offset, t.size, t.terminated, t.text))
            .collect()
    }

    #[test]
    fn text_among_other_bytes() {
        assert_eq!(
            found(b"\x01\x02hello\0\xFF\xFEab\0tail"),
            [
                (2, 6, true, "hello".to_string()),
                (13, 4, false, "tail".to_string())
            ]
        );
        assert_eq!(
            found("na\u{EF}ve \u{2014} \u{1F600}\0".as_bytes()),
            [(0, 16, true, "na\u{EF}ve \u{2014} \u{1F600}".to_string())]
        );
        // UTF-16, after an odd number of other characters too.
        let wide: Vec<u8> = "wide".bytes().flat_map(|b| [b, 0]).collect();
        let with = [&b"\x01x"[..], &wide, &[0, 0, 7]].concat();
        let texts = all(&with);
        assert_eq!(texts.len(), 1);
        assert_eq!(texts[0].encoding, Encoding::Utf16);
        assert_eq!(
            (texts[0].offset, texts[0].size, texts[0].text.as_str()),
            (2, 10, "wide")
        );
    }

    #[test]
    fn what_is_no_text() {
        assert!(all(b"").is_empty());
        assert!(all(b"abc\0de\0").is_empty());
        assert!(all(&[0xC3; 64]).is_empty());
        assert!(all(&[0xE2, 0x82]).is_empty());
        assert!(all(&[0; 64]).is_empty());
        assert_eq!(first(b"\0abcd"), None);
        assert_eq!(first(b"abcd\0").unwrap().size, 5);
    }
}

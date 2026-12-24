//! Input, a line at a time.

use std::cell::RefCell;
use std::fmt;
use std::io::{self, BufRead};

use serde_json::Value;
use serde_json::de::Deserializer;

/// How much is kept of the start of a line that is too long: enough to tell
/// whose it is.
const START: usize = 4 << 10;

/// The most room kept for the next line, after a longer one.
const KEPT: usize = 1 << 20;

/// A line of input, without its end.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Line<'a> {
    /// All of it. (Bytes: they may not be text.)
    Whole(&'a [u8]),
    /// One longer than is read; its first bytes.
    TooLong(&'a [u8]),
}

/// The lines of an input that aren't blank, none kept past `longest` bytes.
#[derive(Debug)]
pub struct Lines<R> {
    input: R,
    longest: usize,
    line: Vec<u8>,
}

/// What [`Lines::read`] left in the buffer.
enum Read {
    Whole,
    TooLong,
    End,
}

impl<R: BufRead> Lines<R> {
    /// The lines of `input`, those of over `longest` bytes said to be too
    /// long.
    pub fn new(input: R, longest: usize) -> Self {
        Self {
            input,
            longest,
            line: Vec::new(),
        }
    }

    /// The next line that isn't blank; `None` at the end of the input.
    ///
    /// # Errors
    ///
    /// If the input can't be read.
    pub fn next_line(&mut self) -> io::Result<Option<Line<'_>>> {
        loop {
            match self.read()? {
                Read::End => return Ok(None),
                Read::TooLong => return Ok(Some(Line::TooLong(&self.line))),
                Read::Whole if self.line.trim_ascii().is_empty() => {}
                Read::Whole => return Ok(Some(Line::Whole(&self.line))),
            }
        }
    }

    /// Reads one line, blank or not.
    fn read(&mut self) -> io::Result<Read> {
        self.line.clear();
        self.line.shrink_to(KEPT);
        let mut too_long = false;
        let mut started = false;
        loop {
            let chunk = match self.input.fill_buf() {
                Ok(chunk) => chunk,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(e),
            };
            if chunk.is_empty() {
                break;
            }
            started = true;
            let end = chunk.iter().position(|&b| b == b'\n');
            let part = &chunk[..end.unwrap_or(chunk.len())];
            too_long = too_long || part.len() > self.longest - self.line.len();
            if too_long {
                let wanted = START.saturating_sub(self.line.len()).min(part.len());
                self.line.extend_from_slice(&part[..wanted]);
                self.line.truncate(START);
            } else {
                self.line.extend_from_slice(part);
            }
            let used = part.len() + usize::from(end.is_some());
            self.input.consume(used);
            if end.is_some() {
                break;
            }
        }
        Ok(match (started, too_long) {
            (false, _) => Read::End,
            (_, true) => Read::TooLong,
            (_, false) => Read::Whole,
        })
    }
}

/// The `id` of the message that `start` is the first bytes of, if it is
/// among them (null if not): whose a line too long to read is.
pub(crate) fn id_at_start(start: &[u8]) -> Value {
    /// Reads an object's members until its `id`, which it keeps.
    struct Id<'a>(&'a RefCell<Value>);
    impl<'de> serde::de::Visitor<'de> for Id<'_> {
        type Value = ();
        fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("an object")
        }
        fn visit_map<A: serde::de::MapAccess<'de>>(self, mut map: A) -> Result<(), A::Error> {
            // (Known once something follows it: `7` cut short may be `71`.)
            let mut read = None;
            while let Some(name) = map.next_key::<String>()? {
                if let Some(id) = read.take() {
                    *self.0.borrow_mut() = id;
                }
                if name == "id" {
                    read = Some(map.next_value()?);
                } else {
                    map.next_value::<serde::de::IgnoredAny>()?;
                }
            }
            if let Some(id) = read {
                *self.0.borrow_mut() = id;
            }
            Ok(())
        }
    }
    let id = RefCell::new(Value::Null);
    // (It fails where the bytes end, having read what it could.)
    let _ = serde::Deserializer::deserialize_map(&mut Deserializer::from_slice(start), Id(&id));
    id.into_inner()
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn an_id_is_found_in_what_was_read() {
        for (start, id) in [
            (&br#"{"id": 7, "args": ["size", "aaaa"#[..], json!(7)),
            (
                br#"{"jsonrpc":"2.0","params":{"id":3},"id":"x","method":"aa"#,
                json!("x"),
            ),
            // (Cut in it, it might be another.)
            (br#"{"id": 7"#, json!(null)),
            (br#"{"args": ["aaaa"#, json!(null)),
            (b"\xFF\xFF", json!(null)),
            (b"[[[[", json!(null)),
            (b"", json!(null)),
        ] {
            assert_eq!(id_at_start(start), id, "{}", String::from_utf8_lossy(start));
        }
    }
}

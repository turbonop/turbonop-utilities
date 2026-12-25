//! Source link: where on the Web a module's source files are, which its
//! debug information may say, in JSON.

use serde::Deserialize;

/// What a module's source link says.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct SourceLink {
    /// Paths and their URLs: a path that ends in `*` is of all that start
    /// as it does, and what is after that goes where the URL has its `*`.
    documents: Vec<(String, String)>,
}

#[derive(Deserialize)]
struct Json {
    #[serde(default)]
    documents: serde_json::Map<String, serde_json::Value>,
}

impl SourceLink {
    /// Reads `json`: what isn't one says nothing.
    pub(crate) fn parse(json: &[u8]) -> Self {
        // (Some have a byte order mark.)
        let json = json.strip_prefix(b"\xEF\xBB\xBF").unwrap_or(json);
        let Ok(read) = serde_json::from_slice::<Json>(json) else {
            return Self::default();
        };
        let documents = read.documents.into_iter();
        Self {
            documents: documents
                .filter_map(|(path, url)| Some((path, url.as_str()?.to_owned())))
                .collect(),
        }
    }

    /// The URL of the source file whose path the debug information has as
    /// `path`: by the longest path that is its start, if none is all of it.
    pub(crate) fn url(&self, path: &str) -> Option<String> {
        let same = |a: &str, b: &str| a.to_lowercase() == b.to_lowercase();
        let whole = self.documents.iter().find(|(key, _)| same(key, path));
        if let Some((_, url)) = whole {
            return Some(url.clone());
        }
        let rest = |key: &str| {
            let start = key.strip_suffix('*')?;
            let (its, rest) = path.split_at_checked(start.len())?;
            same(its, start).then_some(rest)
        };
        let among = self.documents.iter();
        let (key, url) = among
            .filter(|(key, _)| rest(key).is_some())
            .max_by_key(|(key, _)| key.len())?;
        Some(url.replacen('*', &escaped(rest(key)?), 1))
    }
}

/// `path` as part of a URL: with `/` between its parts, and what has a
/// meaning of its own there escaped.
fn escaped(path: &str) -> String {
    let mut out = String::with_capacity(path.len());
    for byte in path.bytes() {
        match byte {
            b'\\' | b'/' => out.push('/'),
            b'-' | b'.' | b'_' | b'~' => out.push(char::from(byte)),
            b if b.is_ascii_alphanumeric() => out.push(char::from(b)),
            b => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn urls() {
        let json = br#"{"documents": {
            "C:\\src\\*": "https://example.com/a/*",
            "C:\\src\\lib\\*": "https://example.com/b/*?raw",
            "C:\\src\\one.cs": "https://example.com/one",
            "C:\\bad": 1
        }}"#;
        let link = SourceLink::parse(json);
        let url = |path: &str| link.url(path);
        assert_eq!(
            url(r"c:\SRC\x y\é#.cs").unwrap(),
            "https://example.com/a/x%20y/%C3%A9%23.cs"
        );
        assert_eq!(
            url(r"C:\src\lib\z.cs").unwrap(),
            "https://example.com/b/z.cs?raw"
        );
        assert_eq!(url(r"C:\src\one.cs").unwrap(), "https://example.com/one");
        assert_eq!(url(r"C:\bad"), None);
        assert_eq!(url(r"D:\src\z.cs"), None);
        assert_eq!(url("C:"), None);
        assert_eq!(SourceLink::parse(b"[").url("a"), None);
    }
}

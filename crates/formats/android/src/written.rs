//! XML as it is written: an Android library's manifest, read as the same
//! [`Document`] a compiled one is, as far as its elements and attributes go.
//! What a document type declares isn't read.

use turbonop_core::{Error, ErrorKind, Result};

use crate::value::Value;
use crate::xml::{Attribute, Document, Element, Kind, Node};

/// How deep elements may be in one another: far more than any manifest's.
const DEEPEST: usize = 1 << 10;

impl Document {
    /// Reads XML as it is written, in UTF-8. (Lines aren't counted, and are
    /// all 0; text isn't kept.)
    ///
    /// # Errors
    ///
    /// If `data` isn't XML.
    pub fn parse_text(data: &[u8]) -> Result<Self> {
        let failed = |at: usize| Error::new(ErrorKind::Malformed, at as u64, "XML");
        let text = std::str::from_utf8(data).map_err(|e| failed(e.valid_up_to()))?;
        let mut nodes = Vec::new();
        // The elements not ended: each one's name, and how many namespaces
        // are declared in it and around it.
        let mut open: Vec<(&str, usize)> = Vec::new();
        let mut declared: Vec<(&str, String)> = Vec::new();
        let mut at = 0;
        while let Some(next) = text[at..].find('<') {
            at += next;
            let rest = &text[at..];
            let skipped = [
                ("<!--", "-->"),
                ("<![CDATA[", "]]>"),
                ("<?", "?>"),
                ("<!", ">"),
            ];
            if let Some((_, end)) = skipped.iter().find(|s| rest.starts_with(s.0)) {
                at += rest.find(end).ok_or(failed(at))? + end.len();
                continue;
            }
            if let Some(ended) = rest.strip_prefix("</") {
                let (name, _) = ended.split_once('>').ok_or(failed(at))?;
                let (of, _) = open.pop().ok_or(failed(at))?;
                if of != name.trim_end() {
                    return Err(failed(at));
                }
                declared.truncate(open.last().map_or(0, |o| o.1));
                at += "</>".len() + name.len();
                continue;
            }
            let mut tag = Tag { text, at: at + 1 };
            let name = tag.name().ok_or(failed(at))?;
            let mut attributes = Vec::new();
            let is_empty = loop {
                tag.space();
                if tag.take(">") {
                    break false;
                }
                if tag.take("/>") {
                    break true;
                }
                attributes.push(tag.attribute().ok_or(failed(tag.at))?);
            };
            if open.len() >= DEEPEST {
                return Err(failed(at));
            }
            let depth = u32::try_from(open.len()).unwrap_or(u32::MAX);
            let around = |n: usize| u32::try_from(n).unwrap_or(u32::MAX);
            for (name, uri) in &attributes {
                let prefix = match name.strip_prefix("xmlns") {
                    Some("") => "",
                    Some(rest) if rest.starts_with(':') => &rest[1..],
                    _ => continue,
                };
                nodes.push(Node {
                    depth,
                    namespaces: around(declared.len()),
                    line: 0,
                    kind: Kind::Namespace {
                        prefix: prefix.into(),
                        uri: uri.clone(),
                    },
                });
                declared.push((prefix, uri.clone()));
            }
            // (An attribute without a prefix is in no namespace.)
            let named = |name: &str, is_element: bool| {
                let (prefix, own) = name.split_once(':').unwrap_or(("", name));
                let mut known = declared.iter().rev();
                let uri = known.find(|d| d.0 == prefix).map(|d| d.1.clone());
                let uri = uri.filter(|_| is_element || !prefix.is_empty());
                (uri.unwrap_or_default(), own.to_string())
            };
            let (namespace, own) = named(name, true);
            let attributes = attributes
                .iter()
                .filter(|(n, _)| *n != "xmlns" && !n.starts_with("xmlns:"))
                .map(|(n, value)| {
                    let (namespace, name) = named(n, false);
                    Attribute {
                        namespace,
                        name,
                        id: 0,
                        value: Value::String(0),
                        text: Some(value.clone()),
                        reference: None,
                    }
                })
                .collect();
            nodes.push(Node {
                depth,
                namespaces: around(declared.len()),
                line: 0,
                kind: Kind::Element(Element {
                    namespace,
                    name: own,
                    attributes,
                }),
            });
            if is_empty {
                declared.truncate(open.last().map_or(0, |o| o.1));
            } else {
                open.push((name, declared.len()));
            }
            at = tag.at;
        }
        if nodes.is_empty() || !open.is_empty() {
            return Err(failed(text.len()));
        }
        Ok(Self { nodes })
    }
}

/// An element's tag, read from its name on.
struct Tag<'t> {
    text: &'t str,
    at: usize,
}

impl<'t> Tag<'t> {
    fn rest(&self) -> &'t str {
        &self.text[self.at..]
    }

    fn space(&mut self) {
        let rest = self.rest();
        self.at += rest.len() - rest.trim_start().len();
    }

    fn take(&mut self, what: &str) -> bool {
        let is_next = self.rest().starts_with(what);
        self.at += if is_next { what.len() } else { 0 };
        is_next
    }

    fn name(&mut self) -> Option<&'t str> {
        let rest = self.rest();
        let ends = |c: char| c.is_whitespace() || "=/><\"'".contains(c);
        let (name, _) = rest.split_at(rest.find(ends)?);
        self.at += name.len();
        (!name.is_empty()).then_some(name)
    }

    fn attribute(&mut self) -> Option<(&'t str, String)> {
        let name = self.name()?;
        self.space();
        if !self.take("=") {
            return None;
        }
        self.space();
        let quote = self.rest().chars().next().filter(|c| "\"'".contains(*c))?;
        self.at += 1;
        let (value, _) = self.rest().split_once(quote)?;
        self.at += value.len() + 1;
        Some((name, unescaped(value)))
    }
}

/// `text` with what its entities stand for. (One that isn't known is left as
/// it is.)
fn unescaped(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some((before, after)) = rest.split_once('&') {
        out.push_str(before);
        let known = after.split_once(';').and_then(|(name, after)| {
            let number =
                |digits: &str, radix| char::from_u32(u32::from_str_radix(digits, radix).ok()?);
            let c = match name {
                "amp" => '&',
                "lt" => '<',
                "gt" => '>',
                "quot" => '"',
                "apos" => '\'',
                _ => match name.strip_prefix("#x") {
                    Some(digits) => number(digits, 16)?,
                    None => number(name.strip_prefix('#')?, 10)?,
                },
            };
            Some((c, after))
        });
        if let Some((c, after)) = known {
            out.push(c);
            rest = after;
        } else {
            out.push('&');
            rest = after;
        }
    }
    out + rest
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Manifest;

    #[test]
    fn a_manifest_as_written() {
        let text = r#"<?xml version="1.0" encoding="utf-8"?>
<!-- <not an="element"> -->
<manifest xmlns:a="http://schemas.android.com/apk/res/android" package='a.b' a:versionName = "1 &lt; &#50;&nope;">
    <uses-sdk a:minSdkVersion="24"
        a:targetSdkVersion="36" />
    <uses-permission a:name="p.Q"></uses-permission>
    <application a:debuggable="true"><activity a:name=".M"/><activity a:name=".N"/></application>
</manifest>
"#;
        let document = Document::parse_text(text.as_bytes()).unwrap();
        let manifest = Manifest::of(&document, None);
        assert_eq!(manifest.package, "a.b");
        assert_eq!(manifest.version_name.as_deref(), Some("1 < 2&nope;"));
        assert_eq!(manifest.min_sdk.as_deref(), Some("24"));
        assert_eq!(manifest.target_sdk.as_deref(), Some("36"));
        assert_eq!(manifest.permissions, ["p.Q"]);
        assert!(manifest.debuggable);
        assert_eq!(manifest.components, [2, 0, 0, 0]);
        // Cut short anywhere, it isn't one; and nothing panics.
        let end = text.trim_end().len();
        for cut in 0..end {
            assert!(
                Document::parse_text(&text.as_bytes()[..cut]).is_err(),
                "{cut}"
            );
        }
    }

    #[test]
    fn what_isn_t_xml() {
        for text in [
            "",
            "text",
            "<a></b>",
            "</a>",
            "<a b></a>",
            "<a b=c/>",
            "<>",
            "<a",
            "<!--",
        ] {
            assert!(Document::parse_text(text.as_bytes()).is_err(), "{text}");
        }
        let deep = "<a>".repeat(DEEPEST + 1);
        assert!(Document::parse_text(deep.as_bytes()).is_err());
        assert!(Document::parse_text(b"<a \xFF/>").is_err());
    }
}

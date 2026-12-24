//! Compiled XML: what `aapt2` makes of an APK's manifest, layouts, and other
//! XML resources. Names are in a string pool, attributes have their
//! resource's id and a typed value, and references to resources are their
//! ids.

use std::fmt::Write as _;

use turbonop_core::Result;

use crate::chunk::{Chunk, kind, malformed};
use crate::strings::StringPool;
use crate::value::{self, Value};

/// No string.
const NONE: u32 = 0xFFFF_FFFF;

/// The namespace of the attributes Android itself knows.
pub const ANDROID: &str = "http://schemas.android.com/apk/res/android";

/// An XML document: its nodes in the order they start, each with how deep
/// it is.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Document {
    /// The nodes.
    pub nodes: Vec<Node>,
}

/// A node of a document.
#[derive(Clone, Debug, PartialEq)]
pub struct Node {
    /// How many elements it is in.
    pub depth: u32,
    /// How many namespaces are declared around it.
    pub namespaces: u32,
    /// Its line in the source.
    pub line: u32,
    /// What it is.
    pub kind: Kind,
}

/// A kind of node.
#[derive(Clone, Debug, PartialEq)]
pub enum Kind {
    /// A namespace's declaration, before the element it is on.
    Namespace {
        /// `android`.
        prefix: String,
        /// `http://schemas.android.com/apk/res/android`.
        uri: String,
    },
    /// An element.
    Element(Element),
    /// Text.
    Text(String),
}

/// An element.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Element {
    /// Its namespace, or nothing.
    pub namespace: String,
    /// Its name.
    pub name: String,
    /// Its attributes.
    pub attributes: Vec<Attribute>,
}

/// An attribute.
#[derive(Clone, Debug, PartialEq)]
pub struct Attribute {
    /// Its namespace, or nothing.
    pub namespace: String,
    /// Its name.
    pub name: String,
    /// The id of the attribute's own resource, or 0.
    pub id: u32,
    /// Its value.
    pub value: Value,
    /// Its text: a string's, or what the source had, if it is kept.
    pub text: Option<String>,
    /// The name of the resource it refers to, where that is written (in a
    /// bundle).
    pub reference: Option<String>,
}

impl Element {
    /// The attribute `name` of Android's namespace (a hand-made or
    /// obfuscated file's may have only its id, `id`).
    pub fn android(&self, name: &str, id: u32) -> Option<&Attribute> {
        let mut all = self.attributes.iter();
        all.find(|a| (a.namespace == ANDROID && a.name == name) || (id != 0 && a.id == id))
    }

    /// The attribute `name` of no namespace.
    pub fn plain(&self, name: &str) -> Option<&Attribute> {
        let mut all = self.attributes.iter();
        all.find(|a| a.namespace.is_empty() && a.name == name)
    }
}

/// Whether `data` starts as compiled XML does.
pub fn is_compiled(data: &[u8]) -> bool {
    data.starts_with(&[3, 0, 8, 0])
}

impl Document {
    /// Reads compiled XML.
    ///
    /// # Errors
    ///
    /// If `data` isn't that, or is damaged.
    pub fn parse(data: &[u8]) -> Result<Self> {
        let whole = Chunk::read(data, 0, 0)?;
        if whole.kind != kind::XML {
            return Err(malformed(0, "compiled XML"));
        }
        let mut strings = StringPool::default();
        let mut ids: Option<Chunk<'_>> = None;
        let mut nodes = Vec::new();
        let (mut depth, mut namespaces) = (0u32, 0u32);
        for c in whole.children() {
            let c = c?;
            let what = "XML node";
            let line = || c.u32(8, what);
            let text = |at: u32| match at {
                NONE => String::new(),
                at => strings.get(at).unwrap_or_else(|| "?".into()),
            };
            let node = |line, kind| Node {
                depth,
                namespaces,
                line,
                kind,
            };
            match c.kind {
                kind::STRING_POOL => strings = StringPool::of(&c)?,
                kind::XML_RESOURCE_MAP => ids = Some(c),
                kind::XML_START_NAMESPACE => {
                    let of = Kind::Namespace {
                        prefix: text(c.u32(c.header_size, what)?),
                        uri: text(c.u32(c.header_size + 4, what)?),
                    };
                    nodes.push(node(line()?, of));
                    namespaces += 1;
                }
                kind::XML_END_NAMESPACE => namespaces = namespaces.saturating_sub(1),
                kind::XML_START_ELEMENT => {
                    let element = element(&c, ids.as_ref(), &strings)?;
                    nodes.push(node(line()?, Kind::Element(element)));
                    depth += 1;
                }
                kind::XML_END_ELEMENT => depth = depth.saturating_sub(1),
                kind::XML_TEXT => {
                    let of = Kind::Text(text(c.u32(c.header_size, what)?));
                    nodes.push(node(line()?, of));
                }
                _ => {}
            }
        }
        Ok(Self { nodes })
    }

    /// Its elements, each with how deep it is, in order.
    pub fn elements(&self) -> impl Iterator<Item = (u32, &Element)> {
        self.nodes.iter().filter_map(|n| match &n.kind {
            Kind::Element(e) => Some((n.depth, e)),
            _ => None,
        })
    }

    /// It as `aapt2 dump xmltree` writes it.
    pub fn render(&self) -> String {
        let mut out = String::new();
        for n in &self.nodes {
            let indent = (2 * n.namespaces as usize + 4 * n.depth as usize).min(400);
            let _ = write!(out, "{:indent$}", "");
            let _ = match &n.kind {
                Kind::Namespace { prefix, uri } => {
                    writeln!(out, "N: {prefix}={uri} (line={})", n.line)
                }
                Kind::Text(text) => {
                    let text = text.replace('\\', "\\\\").replace('\n', "\\n");
                    writeln!(out, "T: '{}'", text.replace('"', "\\\""))
                }
                Kind::Element(e) => {
                    let name = qualified(&e.namespace, &e.name);
                    writeln!(out, "E: {name} (line={})", n.line)
                }
            };
            let Kind::Element(e) = &n.kind else { continue };
            for a in &e.attributes {
                let name = qualified(&a.namespace, &a.name);
                let _ = write!(out, "{:indent$}  A: {name}", "");
                if a.id != 0 {
                    let _ = write!(out, "({:#010x})", a.id);
                }
                let _ = match (a.value, &a.text, &a.reference) {
                    (_, _, Some(name)) => write!(out, "=@{name}"),
                    (Value::String(_), Some(text), _) => write!(out, "=\"{text}\""),
                    (value, ..) => write!(out, "={value}"),
                };
                if let Some(raw) = &a.text {
                    let _ = write!(out, " (Raw: \"{raw}\")");
                }
                out.push('\n');
            }
        }
        out
    }
}

fn qualified(namespace: &str, name: &str) -> String {
    if namespace.is_empty() {
        name.to_string()
    } else {
        format!("{namespace}:{name}")
    }
}

fn element(c: &Chunk<'_>, ids: Option<&Chunk<'_>>, strings: &StringPool<'_>) -> Result<Element> {
    let what = "XML element";
    let at = c.header_size;
    let text = |at: u32| match at {
        NONE => String::new(),
        at => strings.get(at).unwrap_or_else(|| "?".into()),
    };
    let first = at + usize::from(c.u16(at + 8, what)?);
    let each = usize::from(c.u16(at + 10, what)?);
    let count = usize::from(c.u16(at + 12, what)?);
    let mut attributes = Vec::new();
    for i in 0..count {
        if each < 12 + value::SIZE {
            return Err(malformed(c.offset, what));
        }
        let at = first + i * each;
        let name = c.u32(at + 4, what)?;
        let id = ids.and_then(|c| {
            let at = c.header_size.checked_add((name as usize).checked_mul(4)?)?;
            c.u32(at, what).ok()
        });
        let raw = c.u32(at + 8, what)?;
        let value = Value::read(c, at + 12)?;
        let raw = (raw != NONE).then(|| text(raw));
        let own = match value {
            Value::String(at) => strings.get(at),
            _ => None,
        };
        attributes.push(Attribute {
            namespace: text(c.u32(at, what)?),
            name: text(name),
            id: id.unwrap_or(0),
            value,
            text: own.or(raw),
            reference: None,
        });
    }
    Ok(Element {
        namespace: text(c.u32(at, what)?),
        name: text(c.u32(at + 4, what)?),
        attributes,
    })
}

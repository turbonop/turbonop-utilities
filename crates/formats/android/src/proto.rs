//! Compiled XML as an Android App Bundle has it: a protocol buffer
//! (`aapt.pb.XmlNode` of AOSP's `Resources.proto`), read as the same
//! [`Document`] an APK's is.

use turbonop_core::{Error, ErrorKind, Result};

use crate::value::Value;
use crate::xml::{Attribute, Document, Element, Kind, Node};

/// A field of a message.
#[derive(Clone, Copy, Debug)]
pub(crate) enum Field<'d> {
    /// A number, of either width.
    Number(u64),
    /// A string, bytes, or a message: where it is, too.
    Bytes(usize, &'d [u8]),
}

/// The fields of a message.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Fields<'d> {
    data: &'d [u8],
    at: usize,
    /// Where `data` is in the file.
    base: usize,
}

impl<'d> Fields<'d> {
    pub fn new(base: usize, data: &'d [u8]) -> Self {
        Self { data, at: 0, base }
    }

    /// Where the next field starts in the file.
    pub fn place(&self) -> usize {
        self.base + self.at
    }

    fn error(&self, kind: ErrorKind) -> Error {
        Error::new(kind, (self.base + self.at) as u64, "protocol buffer")
    }

    fn varint(&mut self) -> Result<u64> {
        let mut v = 0u64;
        for shift in (0..64).step_by(7) {
            let b = *self
                .data
                .get(self.at)
                .ok_or(self.error(ErrorKind::Truncated))?;
            self.at += 1;
            v |= u64::from(b & 0x7F) << shift;
            if b & 0x80 == 0 {
                return Ok(v);
            }
        }
        Err(self.error(ErrorKind::Malformed))
    }

    fn take(&mut self, size: usize) -> Result<&'d [u8]> {
        let end = self.at.checked_add(size);
        let taken = end.and_then(|end| self.data.get(self.at..end));
        let taken = taken.ok_or(self.error(ErrorKind::Truncated))?;
        self.at += size;
        Ok(taken)
    }

    fn read(&mut self) -> Result<(u64, Field<'d>)> {
        let tag = self.varint()?;
        let little = |b: &[u8]| b.iter().rev().fold(0, |v, &b| v << 8 | u64::from(b));
        let field = match tag & 7 {
            0 => Field::Number(self.varint()?),
            1 => Field::Number(little(self.take(8)?)),
            2 => {
                let size = usize::try_from(self.varint()?);
                let size = size.map_err(|_| self.error(ErrorKind::Overflow))?;
                let at = self.base + self.at;
                Field::Bytes(at, self.take(size)?)
            }
            5 => Field::Number(little(self.take(4)?)),
            _ => return Err(self.error(ErrorKind::Malformed)),
        };
        Ok((tag >> 3, field))
    }
}

impl<'d> Iterator for Fields<'d> {
    type Item = Result<(u64, Field<'d>)>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.at >= self.data.len() {
            return None;
        }
        let read = self.read();
        if read.is_err() {
            self.at = self.data.len();
        }
        Some(read)
    }
}

pub(crate) fn text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

/// A number's low 32 bits (a negative one is sign-extended).
#[expect(
    clippy::cast_possible_truncation,
    reason = "a 32-bit field's upper half only repeats its sign"
)]
pub(crate) fn low(v: u64) -> u32 {
    v as u32
}

impl Document {
    /// Reads a bundle's compiled XML.
    ///
    /// # Errors
    ///
    /// If `data` isn't that, or is damaged.
    pub fn parse_proto(data: &[u8]) -> Result<Self> {
        let mut nodes = Vec::new();
        // (Each element's children yet to be read, by a stack of our own:
        // how deep they go is the file's to say.)
        let mut stack: Vec<(std::vec::IntoIter<Child<'_>>, u32)> = Vec::new();
        let root = Child {
            base: 0,
            data,
            depth: 0,
        };
        stack.push((vec![root].into_iter(), 0));
        while let Some((children, namespaces)) = stack.last_mut() {
            let namespaces = *namespaces;
            let Some(child) = children.next() else {
                stack.pop();
                continue;
            };
            let (own, declared) = node(&child, namespaces, &mut nodes)?;
            if !own.is_empty() {
                stack.push((own.into_iter(), namespaces + declared));
            }
        }
        if !nodes.iter().any(|n| matches!(n.kind, Kind::Element(_))) {
            return Err(Error::new(ErrorKind::Malformed, 0, "a bundle's XML"));
        }
        Ok(Self { nodes })
    }
}

/// A node yet to be read.
struct Child<'d> {
    base: usize,
    data: &'d [u8],
    depth: u32,
}

/// Reads a node (`XmlNode`) into `nodes`: its children, and how many
/// namespaces it declares.
fn node<'d>(
    of: &Child<'d>,
    mut namespaces: u32,
    nodes: &mut Vec<Node>,
) -> Result<(Vec<Child<'d>>, u32)> {
    let mut line = 0;
    let mut element = None;
    for f in Fields::new(of.base, of.data) {
        match f? {
            (1, Field::Bytes(at, e)) => element = Some((at, e)),
            (2, Field::Bytes(_, t)) => {
                let kind = Kind::Text(text(t));
                nodes.push(Node {
                    depth: of.depth,
                    namespaces,
                    line: 0,
                    kind,
                });
            }
            (3, Field::Bytes(at, position)) => {
                for f in Fields::new(at, position) {
                    if let (1, Field::Number(n)) = f? {
                        line = low(n);
                    }
                }
            }
            _ => {}
        }
    }
    let mut children = Vec::new();
    let Some((at, data)) = element else {
        return Ok((children, 0));
    };
    let mut e = Element::default();
    let mut declared = 0;
    for f in Fields::new(at, data) {
        match f? {
            (1, Field::Bytes(at, declaration)) => {
                let (mut prefix, mut uri) = (String::new(), String::new());
                for f in Fields::new(at, declaration) {
                    match f? {
                        (1, Field::Bytes(_, t)) => prefix = text(t),
                        (2, Field::Bytes(_, t)) => uri = text(t),
                        _ => {}
                    }
                }
                nodes.push(Node {
                    depth: of.depth,
                    namespaces,
                    line,
                    kind: Kind::Namespace { prefix, uri },
                });
                declared += 1;
                namespaces += 1;
            }
            (2, Field::Bytes(_, t)) => e.namespace = text(t),
            (3, Field::Bytes(_, t)) => e.name = text(t),
            (4, Field::Bytes(at, a)) => e.attributes.push(attribute(at, a)?),
            (5, Field::Bytes(base, data)) => children.push(Child {
                base,
                data,
                depth: of.depth.saturating_add(1),
            }),
            _ => {}
        }
    }
    nodes.push(Node {
        depth: of.depth,
        namespaces,
        line,
        kind: Kind::Element(e),
    });
    Ok((children, declared))
}

/// `XmlAttribute`.
fn attribute(at: usize, data: &[u8]) -> Result<Attribute> {
    let mut out = Attribute {
        namespace: String::new(),
        name: String::new(),
        id: 0,
        value: Value::String(0),
        text: None,
        reference: None,
    };
    let mut compiled = None;
    for f in Fields::new(at, data) {
        match f? {
            (1, Field::Bytes(_, t)) => out.namespace = text(t),
            (2, Field::Bytes(_, t)) => out.name = text(t),
            (3, Field::Bytes(_, t)) => out.text = Some(text(t)),
            (5, Field::Number(n)) => out.id = low(n),
            (6, Field::Bytes(at, item)) => compiled = Some((at, item)),
            _ => {}
        }
    }
    let Some((at, item)) = compiled else {
        return Ok(out);
    };
    for f in Fields::new(at, item) {
        match f? {
            // A reference: whether an attribute, its id, its name.
            (1, Field::Bytes(at, reference)) => {
                let (value, name) = self::reference(at, reference)?;
                out.value = value;
                out.reference = name.or(out.reference);
            }
            // A string.
            (2, Field::Bytes(at, string)) => {
                for f in Fields::new(at, string) {
                    if let (1, Field::Bytes(_, t)) = f? {
                        out.text = Some(text(t));
                    }
                }
            }
            // A value of another type.
            (7, Field::Bytes(at, value)) => {
                out.value = primitive(at, value)?.unwrap_or(out.value);
            }
            _ => {}
        }
    }
    Ok(out)
}

/// `Reference`: to a resource or an attribute, and its name, if it is
/// written.
pub(crate) fn reference(at: usize, data: &[u8]) -> Result<(Value, Option<String>)> {
    let (mut is_attribute, mut id, mut name) = (false, 0, None);
    for f in Fields::new(at, data) {
        match f? {
            (1, Field::Number(n)) => is_attribute = n == 1,
            (2, Field::Number(n)) => id = low(n),
            (3, Field::Bytes(_, t)) => name = Some(text(t)),
            _ => {}
        }
    }
    let value = match is_attribute {
        true => Value::Attribute(id),
        false => Value::Reference(id),
    };
    Ok((value, name))
}

/// `Primitive`: a number, a color, a truth value.
pub(crate) fn primitive(at: usize, data: &[u8]) -> Result<Option<Value>> {
    let mut out = None;
    for f in Fields::new(at, data) {
        out = Some(match f? {
            (1, _) => Value::Null(false),
            (2, _) => Value::Null(true),
            (3, Field::Number(n)) => Value::Float(low(n)),
            (6, Field::Number(n)) => Value::Decimal(low(n)),
            (7, Field::Number(n)) => Value::Hexadecimal(low(n)),
            (8, Field::Number(n)) => Value::Boolean(n != 0),
            (9..=12, Field::Number(n)) => Value::Color(low(n)),
            (13, Field::Number(n)) => Value::Dimension(low(n)),
            (14, Field::Number(n)) => Value::Fraction(low(n)),
            _ => continue,
        });
    }
    Ok(out)
}

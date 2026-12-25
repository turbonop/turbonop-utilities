//! A document as XML again: what a person would have written, as far as it
//! is known. What `aapt2` compiled away is gone: comments, entities, and which
//! of several names of one value was written.

use std::fmt::Write as _;

use crate::names::Names;
use crate::value::Value;
use crate::xml::{ANDROID, Attribute, Document, Kind};

/// The most that a line is indented, and the most namespaces around an
/// element that are looked through: many times what any has, but a damaged
/// document's.
const MOST_AROUND: usize = 100;

impl Document {
    /// It as XML, its resources and values by their `names`, where they are
    /// known.
    pub fn to_xml(&self, names: &Names) -> String {
        let mut out = String::new();
        // The elements not ended yet, each with its depth, and the namespaces
        // declared.
        let mut open: Vec<(usize, String)> = Vec::new();
        let mut around: Vec<(&str, &str)> = Vec::new();
        let mut declared = 0;
        let mut is_written = false;
        for (i, n) in self.nodes.iter().enumerate() {
            if std::mem::take(&mut is_written) {
                continue;
            }
            let depth = n.depth as usize;
            end_to(&mut out, &mut open, depth);
            around.truncate(n.namespaces as usize);
            declared = declared.min(around.len());
            match &n.kind {
                Kind::Namespace { prefix, uri } => around.push((prefix, uri)),
                // (What is between the lines of a source.)
                Kind::Text(text) if text.trim().is_empty() => {}
                Kind::Text(text) => {
                    indent(&mut out, depth);
                    out.push_str(&escaped(text.trim()));
                    out.push('\n');
                }
                Kind::Element(e) => {
                    let name_in = |namespace: &str, name: &str| {
                        let known = around.iter().rev().take(MOST_AROUND);
                        let mut known = known.filter(|k| k.1 == namespace);
                        match known.next() {
                            _ if namespace.is_empty() => name.to_string(),
                            Some((prefix, _)) => format!("{prefix}:{name}"),
                            None if namespace == ANDROID => format!("android:{name}"),
                            None => name.to_string(),
                        }
                    };
                    let mut all: Vec<(String, String)> = around[declared..]
                        .iter()
                        .map(|(prefix, uri)| (format!("xmlns:{prefix}"), escaped(uri)))
                        .collect();
                    declared = around.len();
                    all.extend(e.attributes.iter().map(|a| {
                        // (A package can be without its attributes' names.)
                        let name = match a.name.is_empty() {
                            true => format!("attribute-{:#010x}", a.id),
                            false => name_in(&a.namespace, &a.name),
                        };
                        (name, escaped(&shown(a, names)))
                    }));
                    indent(&mut out, depth);
                    let name = name_in(&e.namespace, &e.name);
                    let _ = write!(out, "<{name}");
                    let each_own_line = all.len() > 1;
                    for (attribute, value) in all {
                        if each_own_line {
                            out.push('\n');
                            indent(&mut out, depth + 1);
                        } else {
                            out.push(' ');
                        }
                        let _ = write!(out, "{attribute}=\"{value}\"");
                    }
                    let mut rest = self.nodes[i + 1..].iter();
                    let within = [rest.next(), rest.next()]
                        .map(|next| next.filter(|next| next.depth > n.depth));
                    match within.map(|next| next.map(|next| &next.kind)) {
                        [None, _] => out.push_str("/>\n"),
                        // (Text alone is on the element's line, as it is.)
                        [Some(Kind::Text(text)), None] => {
                            let _ = writeln!(out, ">{}</{name}>", escaped(text));
                            is_written = true;
                        }
                        _ => {
                            out.push_str(">\n");
                            open.push((depth, name));
                        }
                    }
                }
            }
        }
        end_to(&mut out, &mut open, 0);
        out
    }
}

/// Ends the elements that what is at `depth` isn't in.
fn end_to(out: &mut String, open: &mut Vec<(usize, String)>, depth: usize) {
    while let Some((at, name)) = open.pop_if(|o| o.0 >= depth) {
        indent(out, at);
        let _ = writeln!(out, "</{name}>");
    }
}

fn indent(out: &mut String, depth: usize) {
    let by = 4 * depth.min(MOST_AROUND);
    let _ = write!(out, "{:by$}", "");
}

/// An attribute's value: text as it is, a reference by its name, and a
/// number by what it is called.
fn shown(a: &Attribute, names: &Names) -> String {
    let named = |id: u32, mark: char| {
        let name = (id != 0).then(|| names.resource(id)).flatten();
        name.map_or_else(|| a.value.to_string(), |name| format!("{mark}{name}"))
    };
    match (a.value, &a.text, &a.reference) {
        (Value::Attribute(_) | Value::DynamicAttribute(_), _, Some(name)) => format!("?{name}"),
        (_, _, Some(name)) => format!("@{name}"),
        (Value::String(_), Some(text), _) => text.clone(),
        (Value::Reference(id) | Value::DynamicReference(id), ..) => named(id, '@'),
        (Value::Attribute(id) | Value::DynamicAttribute(id), ..) => named(id, '?'),
        // (A bundle's can have what was written.)
        (Value::Decimal(v) | Value::Hexadecimal(v), text, _) => {
            let known = || names.value(a.id, v).unwrap_or_else(|| a.value.to_string());
            let written = text.clone().filter(|t| !t.is_empty());
            written.unwrap_or_else(known)
        }
        // (`48dp`, not `48.000000dp`.)
        (value @ (Value::Dimension(_) | Value::Fraction(_)), ..) => {
            let text = value.to_string();
            let end = text.find(|c: char| !c.is_ascii_digit() && !"-.".contains(c));
            let (number, unit) = text.split_at(end.unwrap_or(text.len()));
            let number = match number.contains('.') {
                true => number.trim_end_matches('0').trim_end_matches('.'),
                false => number,
            };
            format!("{number}{unit}")
        }
        (value, ..) => value.to_string(),
    }
}

fn escaped(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            c if c.is_control() => {
                let _ = write!(out, "&#{};", u32::from(c));
            }
            c => out.push(c),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::names::Symbols;
    use crate::xml::{Element, Node};

    fn node(depth: u32, namespaces: u32, kind: Kind) -> Node {
        Node {
            depth,
            namespaces,
            line: 1,
            kind,
        }
    }

    fn element(name: &str, attributes: Vec<Attribute>) -> Kind {
        Kind::Element(Element {
            namespace: String::new(),
            name: name.into(),
            attributes,
        })
    }

    fn attribute(name: &str, value: Value, text: Option<&str>) -> Attribute {
        Attribute {
            namespace: ANDROID.into(),
            name: name.into(),
            id: 7,
            value,
            text: text.map(Into::into),
            reference: None,
        }
    }

    #[test]
    fn a_document_as_xml() {
        let declared = Kind::Namespace {
            prefix: "a".into(),
            uri: ANDROID.into(),
        };
        let qualified = Kind::Element(Element {
            namespace: ANDROID.into(),
            name: "q".into(),
            attributes: vec![],
        });
        let numbered = |id: u32, text: Option<&str>| Attribute {
            id,
            ..attribute("n", Value::Decimal(1), text)
        };
        let referring = Attribute {
            reference: Some("attr/z".into()),
            ..attribute("z", Value::Attribute(9), None)
        };
        let mut names = Names::default();
        names.resources.insert(5, "id/five".into());
        let one = Symbols {
            is_flags: false,
            values: vec![(1, "one".into())],
        };
        names.symbols.insert(8, one);
        let nodes = vec![
            node(0, 0, declared),
            node(
                0,
                1,
                element("r", vec![attribute("x", Value::Reference(5), None)]),
            ),
            node(
                1,
                1,
                element(
                    "s",
                    vec![attribute("t", Value::String(0), Some("1 < \"2\"\n"))],
                ),
            ),
            node(
                1,
                1,
                element("s", vec![attribute("", Value::Attribute(6), None)]),
            ),
            node(2, 1, Kind::Text("\n  ".into())),
            node(2, 1, Kind::Text(" some & more ".into())),
            node(2, 1, qualified),
            node(
                1,
                1,
                element("u", vec![attribute("w", Value::Dimension(0x3001), None)]),
            ),
            node(2, 1, Kind::Text(" as it is ".into())),
            node(1, 1, element("v", vec![numbered(8, None)])),
            node(1, 1, element("v", vec![numbered(8, Some("uno"))])),
            node(1, 1, element("v", vec![numbered(9, Some(""))])),
            node(1, 1, element("v", vec![referring])),
        ];
        let xml = Document { nodes }.to_xml(&names);
        let expected = "\
<r
    xmlns:a=\"http://schemas.android.com/apk/res/android\"
    a:x=\"@id/five\">
    <s a:t=\"1 &lt; &quot;2&quot;&#10;\"/>
    <s attribute-0x00000007=\"?0x00000006\">
        some &amp; more
        <a:q/>
    </s>
    <u a:w=\"48dp\"> as it is </u>
    <v a:n=\"one\"/>
    <v a:n=\"uno\"/>
    <v a:n=\"1\"/>
    <v a:z=\"?attr/z\"/>
</r>
";
        assert_eq!(xml, expected);
    }

    /// Depths that skip some, and go on without end.
    #[test]
    fn depths_that_make_no_sense() {
        let nodes = vec![
            node(9, 3, element("a", vec![])),
            node(u32::MAX, 0, Kind::Text("t".into())),
            node(2, 0, element("b", vec![])),
        ];
        let xml = Document { nodes }.to_xml(&Names::default());
        assert!(xml.ends_with("        <b/>\n"), "{xml}");
    }
}

//! A resource table written as `aapt2 dump resources` writes it.

use std::fmt::Write as _;

use crate::table::{Content, Entry, Listed, Package, Table, Type, names};
use crate::value::Value;

/// The types an attribute may have, by their bits.
const ATTRIBUTE_TYPES: [&str; 8] = [
    "reference",
    "string",
    "integer",
    "boolean",
    "color",
    "float",
    "dimension",
    "fraction",
];
/// An attribute's values are names, one at a time.
const ENUM: u32 = 1 << 16;
/// They are names, any of them together.
const FLAGS: u32 = 1 << 17;

impl Table<'_> {
    /// It as `aapt2 dump resources` writes it: each package's types, each
    /// type's resources, and each one's values, by configuration.
    pub fn render(&self) -> String {
        let mut out = String::new();
        for p in &self.packages {
            let _ = writeln!(out, "Package name={} id={:02x}", p.name, p.id);
            for of in p.type_ids() {
                self.render_type(&mut out, p, of);
            }
        }
        out
    }

    /// The values of `p`'s resources of the type `of`, each in a line, by
    /// the resources' ids. (They are read as they are asked for.)
    pub fn listed<'t>(&'t self, p: &'t Package<'_>, of: u8) -> impl Iterator<Item = Listed> + 't {
        let types: Vec<(&Type<'_>, String)> = p
            .types
            .iter()
            .filter(|t| t.id == of)
            .map(|t| (t, t.config.to_string()))
            .collect();
        let mut all: Vec<(u16, usize, usize)> = Vec::new();
        for (k, (t, _)) in types.iter().enumerate() {
            let places = (0..t.listed_count()).filter_map(|i| t.listed(i));
            all.extend(places.map(|(index, at)| (index, k, at)));
        }
        all.sort_by_key(|e| e.0);
        let type_name = p.type_name(of).unwrap_or_else(|| "?".into());
        all.into_iter().map(move |(index, k, at)| {
            let (t, config) = &types[k];
            let (name, value) = match t.read(index, at) {
                Ok(e) => (p.keys.get(e.key), self.line(&type_name, &e.content)),
                Err(e) => (None, format!("(unreadable: {e})")),
            };
            Listed {
                id: u32::from_be_bytes([p.id, of, 0, 0]) | u32::from(index),
                name: name.unwrap_or_else(|| "?".into()),
                config: config.clone(),
                value,
            }
        })
    }

    /// What a resource of the type `of` is, in a line.
    fn line(&self, of: &str, content: &Content) -> String {
        match content {
            Content::Simple(Value::Boolean(false)) if of == "id" => "(id)".into(),
            Content::Simple(v) => self.shown(*v),
            Content::Bag { parent, values } => {
                let mut text = String::new();
                self.render_bag(&mut text, of, *parent, values);
                let mut lines = text.lines().map(str::trim);
                let first = lines.next().unwrap_or_default();
                // (An array's are in brackets, with commas.)
                let between = if of == "array" { " " } else { "; " };
                let rest: Vec<&str> = lines.collect();
                match rest.is_empty() {
                    true => first.into(),
                    false => format!("{first}: {}", rest.join(between)),
                }
            }
        }
    }

    /// What the values of `p`'s attributes are called, as numbers yet: each
    /// attribute that has names for some, whether they are flags, and each
    /// value with the id of its name.
    pub fn symbol_ids<'t>(
        &'t self,
        p: &'t Package<'_>,
    ) -> impl Iterator<Item = (u32, bool, Vec<(u32, u32)>)> + 't {
        let is_attributes = |t: &&Type<'_>| p.type_name(t.id).as_deref() == Some("attr");
        let types = p.types.iter().filter(is_attributes);
        types.flat_map(move |t| {
            t.entries().filter_map(move |e| {
                let e = e.ok()?;
                let Content::Bag { values, .. } = e.content else {
                    return None;
                };
                let of = values.iter().find(|v| v.0 == names::ATTRIBUTE_TYPE)?;
                let mask = of.1.integer()?;
                let own = values.iter().filter(|v| v.0 >> 16 != of.0 >> 16);
                let own: Vec<_> = own.filter_map(|v| Some((v.1.integer()?, v.0))).collect();
                let id = u32::from_be_bytes([p.id, t.id, 0, 0]) | u32::from(e.index);
                (mask & (ENUM | FLAGS) != 0).then_some((id, mask & FLAGS != 0, own))
            })
        })
    }

    fn render_type(&self, out: &mut String, p: &Package<'_>, of: u8) {
        let mut all: Vec<(u16, String, Entry)> = Vec::new();
        for t in p.types.iter().filter(|t| t.id == of) {
            let config = t.config.to_string();
            // (One that doesn't read is said to be so.)
            for e in t.entries() {
                match e {
                    Ok(e) => all.push((e.index, config.clone(), e)),
                    Err(e) => {
                        let _ = writeln!(out, "  (unreadable: {e})");
                    }
                }
            }
        }
        all.sort_by_key(|e| e.0);
        let type_name = p.type_name(of).unwrap_or_else(|| "?".into());
        let count = all.chunk_by(|a, b| a.0 == b.0).count();
        let _ = writeln!(out, "  type {type_name} id={of:02x} entryCount={count}");
        for same in all.chunk_by(|a, b| a.0 == b.0) {
            let id = u32::from_be_bytes([p.id, of, 0, 0]) | u32::from(same[0].0);
            let name = p.keys.get(same[0].2.key).unwrap_or_else(|| "?".into());
            let public = if same[0].2.is_public { " PUBLIC" } else { "" };
            let _ = write!(out, "    resource {id:#010x} {type_name}/{name}{public}");
            if p.is_staged(of, same[0].0) {
                out.push_str(" STAGED");
            }
            if let Some((staged, _)) = p.aliases.iter().find(|a| a.1 == id) {
                let _ = write!(out, " STAGED_ID={staged:#010x}");
            }
            out.push('\n');
            for (_, config, e) in same {
                let _ = write!(out, "      ({config}) ");
                match &e.content {
                    Content::Simple(Value::Boolean(false)) if type_name == "id" => {
                        out.push_str("(id)\n");
                    }
                    Content::Simple(v) => {
                        let _ = writeln!(out, "{}", indented(&self.shown(*v), 6));
                    }
                    Content::Bag { parent, values } => {
                        self.render_bag(out, &type_name, *parent, values);
                    }
                }
            }
        }
    }

    /// A value: a string in quotes, a file, a reference by its name.
    fn shown(&self, value: Value) -> String {
        match value {
            Value::String(at) => {
                let text = self.strings.get(at).unwrap_or_else(|| "?".into());
                let spans = self.strings.spans(at);
                if !spans.is_empty() {
                    let mut out = format!("(styled string) \"{text}\"");
                    for s in spans {
                        let _ = write!(out, " {}:{},{}", s.tag, s.first, s.last);
                    }
                    return out;
                }
                if text.starts_with("res/") {
                    let kind = match text.rsplit_once('.').map(|(_, e)| e) {
                        Some("xml") => " type=XML",
                        Some("png") => " type=PNG",
                        _ => "",
                    };
                    return format!("(file) {text}{kind}");
                }
                format!("\"{text}\"")
            }
            Value::Reference(id) | Value::DynamicReference(id) if id != 0 => self
                .name(id)
                .map_or_else(|| value.to_string(), |name| format!("@{name}")),
            Value::Attribute(id) | Value::DynamicAttribute(id) => self
                .name(id)
                .map_or_else(|| value.to_string(), |name| format!("?{name}")),
            v => v.to_string(),
        }
    }

    /// A resource of several values: `of` is its type's name.
    fn render_bag(&self, out: &mut String, of: &str, parent: u32, values: &[(u32, Value)]) {
        let named = |id: u32| match self.name(id) {
            Some(name) => {
                let name = name.split_once('/').map_or(&*name, |(_, n)| n).to_string();
                format!("{name}({id:#010x})")
            }
            None => format!("{id:#010x}"),
        };
        match of {
            "attr" | "^attr-private" => {
                let find = |name| {
                    let found = values.iter().find(|v| v.0 == name);
                    found.map(|(_, v)| v.integer().unwrap_or(0))
                };
                let mask = find(names::ATTRIBUTE_TYPE).unwrap_or(0);
                let _ = write!(out, "(attr) type={}", attribute_types(mask));
                let own: Vec<&(u32, Value)> = values
                    .iter()
                    .filter(|v| v.0 >> 16 != names::ATTRIBUTE_TYPE >> 16)
                    .collect();
                if !own.is_empty() {
                    let _ = write!(out, " size={}", own.len());
                }
                out.push('\n');
                for (name, v) in own {
                    let v = v.integer().unwrap_or(0);
                    let _ = writeln!(out, "        {}={v:#010x}", named(*name));
                }
            }
            "array" => {
                let _ = writeln!(out, "(array) size={}", values.len());
                let all: Vec<String> = values.iter().map(|v| self.shown(v.1)).collect();
                // (Four to a line.)
                let lines: Vec<String> = all.chunks(4).map(|c| c.join(", ")).collect();
                let lines = indented(&lines.join(", \n"), 9);
                let _ = writeln!(out, "        [{lines}]");
            }
            "plurals" => {
                let _ = writeln!(out, "(plurals) size={}", values.len());
                // (In the order Android has their names in.)
                let quantities = ["other", "zero", "one", "two", "few", "many"];
                for quantity in ["zero", "one", "two", "few", "many", "other"] {
                    for (name, v) in values {
                        let at = name.wrapping_sub(names::PLURAL_OTHER) as usize;
                        if quantities.get(at) == Some(&quantity) {
                            let _ = writeln!(
                                out,
                                "        {quantity}={}",
                                indented(&self.shown(*v), 8)
                            );
                        }
                    }
                }
            }
            _ => {
                let _ = write!(out, "(style) size={}", values.len());
                if parent != 0 {
                    let _ = match self.name(parent) {
                        Some(name) => write!(out, " parent={name} ({parent:#010x})"),
                        None => write!(out, " parent={parent:#010x}"),
                    };
                }
                out.push('\n');
                for (name, v) in values {
                    let _ = writeln!(
                        out,
                        "        {}={}",
                        named(*name),
                        indented(&self.shown(*v), 8)
                    );
                }
            }
        }
    }
}

/// The types an attribute may have, of its `mask`: `reference|color`.
pub(crate) fn attribute_types(mask: u32) -> String {
    let mut kinds: Vec<&str> = Vec::new();
    if mask & 0xFFFF == 0xFFFF {
        kinds.push("any");
    } else {
        let each = ATTRIBUTE_TYPES.iter().enumerate();
        kinds.extend(each.filter(|(i, _)| mask >> i & 1 != 0).map(|(_, n)| *n));
    }
    kinds.extend((mask & ENUM != 0).then_some("enum"));
    kinds.extend((mask & FLAGS != 0).then_some("flags"));
    kinds.join("|")
}

/// Text whose lines after the first, but empty ones, are `by` further in.
fn indented(text: &str, by: usize) -> String {
    let mut lines = text.split('\n');
    let mut out = lines.next().unwrap_or_default().to_string();
    for line in lines {
        out.push('\n');
        if !line.is_empty() {
            let _ = write!(out, "{:by$}{line}", "");
        }
    }
    out
}

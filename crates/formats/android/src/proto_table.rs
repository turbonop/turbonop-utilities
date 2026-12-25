//! An Android App Bundle's resource table: a protocol buffer
//! (`aapt.pb.ResourceTable` of AOSP's `Resources.proto`), its values given
//! as [`Table::listed`](crate::Table::listed) gives an APK's.

use std::fmt::Write as _;
use std::ops::Range;

use turbonop_core::Result;

use crate::config::Config;
use crate::proto::{Field, Fields, low, reference, text};
use crate::table::{Listed, Span};
use crate::text::attribute_types;
use crate::value::Value;

/// The values of a package's resources of one type.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ListedType {
    /// The package's name.
    pub package: String,
    /// The type's: `string`.
    pub name: String,
    /// The values, in the order the table has them in.
    pub values: Vec<Listed>,
}

/// Reads a bundle's table: its types, in order.
///
/// # Errors
///
/// If `data` isn't one, or is damaged.
pub fn listed(data: &[u8]) -> Result<Vec<ListedType>> {
    let mut out = Vec::new();
    for f in Fields::new(0, data) {
        if let (2, Field::Bytes(at, p)) = f? {
            package(at, p, &mut out)?;
        }
    }
    Ok(out)
}

/// What each byte of a bundle's table is for, in order, as
/// [`Table::spans`](crate::Table::spans) says it of an APK's: a type's
/// resources with their names and default values (`string`), their values for
/// another configuration (`string (de)`), and where they were in the sources
/// (`[sources]`). What no run has is the headers of what holds the others.
///
/// # Errors
///
/// If `data` isn't one, or is damaged.
pub fn spans(data: &[u8]) -> Result<Vec<Span>> {
    let mut out = Vec::new();
    for field in placed(0, data) {
        match field? {
            (place, 1, Field::Bytes(..)) => add(&mut out, "[sources]", place),
            (_, 2, Field::Bytes(at, package)) => {
                for field in placed(at, package) {
                    if let (place, 3, Field::Bytes(at, of)) = field? {
                        type_spans(place, at, of, &mut out)?;
                    }
                }
            }
            _ => {}
        }
    }
    Ok(out)
}

/// The fields of a message, each with where it starts and ends.
fn placed(at: usize, data: &[u8]) -> impl Iterator<Item = Result<(Range<usize>, u64, Field<'_>)>> {
    let mut fields = Fields::new(at, data);
    std::iter::from_fn(move || {
        let start = fields.place();
        let read = fields.next()?;
        Some(read.map(|(number, field)| (start..fields.place(), number, field)))
    })
}

/// Adds a run, to the one before it if that is of the same.
fn add(out: &mut Vec<Span>, name: &str, place: Range<usize>) {
    if place.is_empty() {
        return;
    }
    let (start, size) = (place.start as u64, place.len() as u64);
    match out.last_mut() {
        Some(last) if last.name == name && last.start + last.size == start => last.size += size,
        _ => out.push(Span {
            name: name.into(),
            start,
            size,
        }),
    }
}

/// Adds the runs of a type, all of `place`.
fn type_spans(place: Range<usize>, at: usize, data: &[u8], out: &mut Vec<Span>) -> Result<()> {
    let mut name = String::from("?");
    let mut entries = Vec::new();
    for f in Fields::new(at, data) {
        match f? {
            (2, Field::Bytes(_, t)) => name = text(t),
            (3, Field::Bytes(at, e)) => entries.push((at, e)),
            _ => {}
        }
    }
    let mut done = place.start;
    for (at, data) in entries {
        for field in placed(at, data) {
            let (place, 6, Field::Bytes(at, value)) = field? else {
                continue;
            };
            let mut config = Config::default();
            for f in Fields::new(at, value) {
                if let (1, Field::Bytes(at, c)) = f? {
                    config = configuration(at, c)?;
                }
            }
            if !config.is_default() {
                add(out, &name, done..place.start);
                done = place.end;
                add(out, &format!("{name} ({config})"), place);
            }
        }
    }
    add(out, &name, done..place.end);
    Ok(())
}

fn package(at: usize, data: &[u8], out: &mut Vec<ListedType>) -> Result<()> {
    let (mut package_id, mut name) = (0, String::new());
    let mut types = Vec::new();
    for f in Fields::new(at, data) {
        match f? {
            (1, Field::Bytes(at, id)) => package_id = number(at, id)?,
            (2, Field::Bytes(_, t)) => name = text(t),
            (3, Field::Bytes(at, t)) => types.push((at, t)),
            _ => {}
        }
    }
    for (at, data) in types {
        let mut one = ListedType {
            package: name.clone(),
            ..ListedType::default()
        };
        let mut type_id = 0;
        let mut entries = Vec::new();
        for f in Fields::new(at, data) {
            match f? {
                (1, Field::Bytes(at, id)) => type_id = number(at, id)?,
                (2, Field::Bytes(_, t)) => one.name = text(t),
                (3, Field::Bytes(at, e)) => entries.push((at, e)),
                _ => {}
            }
        }
        let of = (package_id & 0xFF) << 24 | (type_id & 0xFF) << 16;
        for (at, data) in entries {
            entry(at, data, of, &mut one.values)?;
        }
        out.push(one);
    }
    Ok(())
}

/// An id's message: its only field.
fn number(at: usize, data: &[u8]) -> Result<u32> {
    let mut id = 0;
    for f in Fields::new(at, data) {
        if let (1, Field::Number(n)) = f? {
            id = low(n);
        }
    }
    Ok(id)
}

/// A resource of the type `of`: each of its values.
fn entry(at: usize, data: &[u8], of: u32, out: &mut Vec<Listed>) -> Result<()> {
    let (mut id, mut name) = (0, String::new());
    let mut values = Vec::new();
    for f in Fields::new(at, data) {
        match f? {
            (1, Field::Bytes(at, e)) => id = number(at, e)?,
            (2, Field::Bytes(_, t)) => name = text(t),
            (6, Field::Bytes(at, v)) => values.push((at, v)),
            _ => {}
        }
    }
    for (at, data) in values {
        let (mut config, mut value) = (Config::default(), String::new());
        for f in Fields::new(at, data) {
            match f? {
                (1, Field::Bytes(at, c)) => config = configuration(at, c)?,
                (2, Field::Bytes(at, v)) => {
                    for f in Fields::new(at, v) {
                        match f? {
                            (4, Field::Bytes(at, i)) => value = item(at, i)?,
                            (5, Field::Bytes(at, c)) => value = compound(at, c)?,
                            _ => {}
                        }
                    }
                }
                _ => {}
            }
        }
        out.push(Listed {
            id: of | id & 0xFFFF,
            name: name.clone(),
            config: config.to_string(),
            value,
        });
    }
    Ok(())
}

/// `Item`, as text.
fn item(at: usize, data: &[u8]) -> Result<String> {
    let mut out = String::new();
    for f in Fields::new(at, data) {
        match f? {
            (1, Field::Bytes(at, r)) => {
                let (value, name) = reference(at, r)?;
                let mark = if matches!(value, Value::Attribute(_)) {
                    '?'
                } else {
                    '@'
                };
                out = name.map_or_else(|| value.to_string(), |name| format!("{mark}{name}"));
            }
            // A string, raw or not.
            (2 | 3, Field::Bytes(at, s)) => {
                out = format!("\"{}\"", first_text(at, s)?);
            }
            (4, Field::Bytes(at, styled)) => {
                let _ = write!(out, "(styled string) \"{}\"", first_text(at, styled)?);
                for f in Fields::new(at, styled) {
                    if let (2, Field::Bytes(at, span)) = f? {
                        let (mut tag, mut first, mut last) = (String::new(), 0, 0);
                        for f in Fields::new(at, span) {
                            match f? {
                                (1, Field::Bytes(_, t)) => tag = text(t),
                                (2, Field::Number(n)) => first = low(n),
                                (3, Field::Number(n)) => last = low(n),
                                _ => {}
                            }
                        }
                        let _ = write!(out, " {tag}:{first},{last}");
                    }
                }
            }
            (5, Field::Bytes(at, file)) => {
                let path = first_text(at, file)?;
                let kind = match path.rsplit_once('.').map(|(_, e)| e) {
                    Some("xml") => " type=XML",
                    Some("png") => " type=PNG",
                    _ => "",
                };
                out = format!("(file) {path}{kind}");
            }
            (6, Field::Bytes(..)) => out = "(id)".into(),
            (7, Field::Bytes(at, p)) => {
                if let Some(value) = crate::proto::primitive(at, p)? {
                    out = value.to_string();
                }
            }
            _ => {}
        }
    }
    Ok(out)
}

/// A message's first field, which is text.
fn first_text(at: usize, data: &[u8]) -> Result<String> {
    let mut out = String::new();
    for f in Fields::new(at, data) {
        if let (1, Field::Bytes(_, t)) = f? {
            out = text(t);
        }
    }
    Ok(out)
}

/// A reference that names another value: `edges(0x7f020000)`.
fn key(at: usize, data: &[u8]) -> Result<String> {
    let (value, name) = reference(at, data)?;
    let id = value.reference().unwrap_or(0);
    Ok(match name {
        Some(name) => {
            let name = name.split_once('/').map_or(&*name, |(_, n)| n);
            format!("{name}({id:#010x})")
        }
        None => format!("{id:#010x}"),
    })
}

/// `CompoundValue`, in a line.
fn compound(at: usize, data: &[u8]) -> Result<String> {
    for f in Fields::new(at, data) {
        return match f? {
            (1, Field::Bytes(at, d)) => attribute(at, d),
            (2, Field::Bytes(at, d)) => style(at, d),
            (4, Field::Bytes(at, d)) => {
                let mut all = Vec::new();
                for f in Fields::new(at, d) {
                    if let (1, Field::Bytes(at, element)) = f? {
                        all.push(member(at, element, 3)?);
                    }
                }
                Ok(format!("(array) size={}: [{}]", all.len(), all.join(", ")))
            }
            (5, Field::Bytes(at, d)) => plurals(at, d),
            _ => continue,
        };
    }
    Ok(String::new())
}

/// The item that is the field `field` of a message.
fn member(at: usize, data: &[u8], field: u64) -> Result<String> {
    let mut out = String::new();
    for f in Fields::new(at, data) {
        match f? {
            (n, Field::Bytes(at, i)) if n == field => out = item(at, i)?,
            _ => {}
        }
    }
    Ok(out)
}

fn attribute(at: usize, data: &[u8]) -> Result<String> {
    let (mut mask, mut symbols) = (0, Vec::new());
    for f in Fields::new(at, data) {
        match f? {
            (1, Field::Number(n)) => mask = low(n),
            (4, Field::Bytes(at, symbol)) => {
                let (mut name, mut value) = (String::new(), 0);
                for f in Fields::new(at, symbol) {
                    match f? {
                        (3, Field::Bytes(at, r)) => name = key(at, r)?,
                        (4, Field::Number(n)) => value = low(n),
                        _ => {}
                    }
                }
                symbols.push(format!("{name}={value:#010x}"));
            }
            _ => {}
        }
    }
    let kinds = attribute_types(mask);
    Ok(match symbols.is_empty() {
        true => format!("(attr) type={kinds}"),
        false => format!(
            "(attr) type={kinds} size={}: {}",
            symbols.len(),
            symbols.join("; ")
        ),
    })
}

fn style(at: usize, data: &[u8]) -> Result<String> {
    let (mut parent, mut entries) = (String::new(), Vec::new());
    for f in Fields::new(at, data) {
        match f? {
            (1, Field::Bytes(at, r)) => {
                let (value, name) = reference(at, r)?;
                let id = value.reference().unwrap_or(0);
                parent = match name {
                    Some(name) => format!(" parent={name} ({id:#010x})"),
                    None => format!(" parent={id:#010x}"),
                };
            }
            (3, Field::Bytes(at, e)) => {
                let mut name = String::new();
                for f in Fields::new(at, e) {
                    if let (3, Field::Bytes(at, r)) = f? {
                        name = key(at, r)?;
                    }
                }
                entries.push(format!("{name}={}", member(at, e, 4)?));
            }
            _ => {}
        }
    }
    let mut out = format!("(style) size={}{parent}", entries.len());
    if !entries.is_empty() {
        let _ = write!(out, ": {}", entries.join("; "));
    }
    Ok(out)
}

fn plurals(at: usize, data: &[u8]) -> Result<String> {
    let mut all = Vec::new();
    for f in Fields::new(at, data) {
        if let (1, Field::Bytes(at, e)) = f? {
            let mut quantity = 0;
            for f in Fields::new(at, e) {
                if let (3, Field::Number(n)) = f? {
                    quantity = low(n);
                }
            }
            all.push((quantity, member(at, e, 4)?));
        }
    }
    all.sort_by_key(|e| e.0);
    let names = ["zero", "one", "two", "few", "many", "other"];
    let size = all.len();
    let all: Vec<String> = all
        .into_iter()
        .map(|(q, value)| format!("{}={value}", names.get(q as usize).unwrap_or(&"?")))
        .collect();
    Ok(format!("(plurals) size={size}: {}", all.join("; ")))
}

/// `Configuration`.
fn configuration(at: usize, data: &[u8]) -> Result<Config> {
    let mut c = Config::default();
    // (Of a yes and a no, a protocol buffer has the yes first, a table the
    // no.)
    let other = |n: u8| 3u8.saturating_sub(n) & 3;
    for f in Fields::new(at, data) {
        let (field, n) = match f? {
            (3, Field::Bytes(_, t)) => {
                c.set_locale(&text(t));
                continue;
            }
            (field, Field::Number(n)) => (field, low(n)),
            _ => continue,
        };
        let two = u16::try_from(n).unwrap_or(u16::MAX);
        let one = u8::try_from(n).unwrap_or(u8::MAX);
        match field {
            1 => c.country_code = two,
            2 => c.network_code = two,
            4 => c.screen_layout |= (one & 3) << 6,
            5 => c.screen_size.0 = two,
            6 => c.screen_size.1 = two,
            7 => c.width = two,
            8 => c.height = two,
            9 => c.smallest_width = two,
            10 => c.screen_layout |= one & 0xF,
            11 => c.screen_layout |= other(one) << 4,
            12 => c.screen_layout_2 |= other(one),
            13 => c.color_mode |= other(one),
            14 => c.color_mode |= other(one) << 2,
            15 => c.orientation = one,
            16 => c.ui_mode |= one & 0xF,
            17 => c.ui_mode |= other(one) << 4,
            18 => c.density = two,
            19 => c.touchscreen = one,
            20 => c.input_flags |= one & 3,
            21 => c.keyboard = one,
            22 => c.input_flags |= (one & 3) << 2,
            23 => c.navigation = one,
            24 => c.sdk.0 = two,
            26 => c.grammatical_inflection = one,
            _ => {}
        }
    }
    Ok(c)
}

//! What only WebAssembly modules have: tables of functions, memories,
//! globals, data segments, and custom sections; and what every format has,
//! as theirs has it.

use std::collections::{BTreeMap, BTreeSet};

use turbonop_image::WASM_MEMORY;
use turbonop_wasm::{Init, Limits, Module, NAME_GLOBAL, SECTION_CUSTOM, SegmentOffset};

use crate::layout::hex;
use crate::linkage::{self, sets, text};
use crate::side::Side;
use crate::tables::{Compare, Row, Tables, Value};
use crate::{Options, Part};

pub(crate) struct WasmFile;

impl Tables for WasmFile {
    fn parts(&self) -> &'static [(&'static str, Compare)] {
        &[
            ("bytes", crate::layout::bytes),
            ("headers", crate::layout::headers),
            ("sections", crate::layout::sections),
            ("libraries", linkage::libraries),
            ("imports", linkage::imports),
            ("exports", linkage::exports),
            ("initializers", crate::runtime::initializers),
            ("memories", memories),
            ("tables", tables),
            ("globals", globals),
            ("custom", custom),
            ("functions", crate::contents::functions),
            ("data", crate::contents::data),
        ]
    }

    fn headers(&self, s: &Side<'_, '_>) -> Vec<Row> {
        let Some(m) = s.image.wasm() else {
            return Vec::new();
        };
        vec![Row {
            holds: None,
            name: "file header".into(),
            values: vec![Value::number("version", m.version.into(), 4, 4)],
        }]
    }
}

fn limits(l: &Limits) -> String {
    let mut out = l.minimum.to_string();
    match l.maximum {
        Some(most) => out.push_str(&format!(" to {most}")),
        None => out.push_str(" or more"),
    }
    if l.flags & 2 != 0 {
        out.push_str(", shared");
    }
    if l.flags & 4 != 0 {
        out.push_str(", of 64-bit addresses");
    }
    out
}

/// Compares two lists of limits.
fn limited(p: &mut Part, what: &str, unit: &str, a: &[Limits], b: &[Limits]) {
    if a.len() != b.len() {
        p.add(format!("{what} defined: {} | {}", a.len(), b.len()));
    }
    for (i, (x, y)) in a.iter().zip(b).enumerate() {
        if x != y {
            p.add(format!(
                "{unit} of {what} {i}: {} | {}",
                limits(x),
                limits(y)
            ));
        }
    }
}

/// The memories: how large each is, and what the data segments put there
/// (the data are compared by name).
fn memories(a: &Side<'_, '_>, b: &Side<'_, '_>, o: &Options) -> Part {
    let mut p = Part::new("memories", "Memories and data segments", o.rows);
    let (Some(x), Some(y)) = (a.image.wasm(), b.image.wasm()) else {
        return p;
    };
    limited(&mut p, "memories", "pages", &x.memories(), &y.memories());
    let segments = |m: &Module<'_>| -> Vec<(String, u64)> {
        let names = m.names(turbonop_wasm::NAME_DATA_SEGMENT);
        m.data_segment_details()
            .iter()
            .enumerate()
            .map(|(i, d)| {
                let named = names.iter().find(|n| n.index as usize == i);
                let name = named.map_or_else(|| format!("segment {i}"), |n| text(n.name));
                let kind = match d.offset {
                    SegmentOffset::Passive => " (passive)",
                    _ => "",
                };
                (format!("{name}{kind}"), d.size)
            })
            .collect()
    };
    let (x, y) = (segments(x), segments(y));
    let index = |v: &[(String, u64)]| -> BTreeMap<String, u64> { v.iter().cloned().collect() };
    let (in_a, in_b) = (index(&x), index(&y));
    for (name, size) in &x {
        match in_b.get(name) {
            None => p.add(format!("{name}: only in a ({size} bytes)")),
            Some(there) if there != size => {
                p.add(format!("{name}: size {size:#x} | {there:#x}"));
            }
            _ => {}
        }
    }
    for (name, size) in &y {
        if !in_a.contains_key(name) {
            p.add(format!("{name}: only in b ({size} bytes)"));
        }
    }
    p
}

/// The tables: how large each is, and which functions the first holds, so
/// that they can be called through pointers.
fn tables(a: &Side<'_, '_>, b: &Side<'_, '_>, o: &Options) -> Part {
    let mut p = Part::new("tables", "Tables of functions", o.rows);
    let (Some(x), Some(y)) = (a.image.wasm(), b.image.wasm()) else {
        return p;
    };
    limited(&mut p, "tables", "entries", &x.tables(), &y.tables());
    // (Which place each is at is only layout.)
    let functions = |s: &Side<'_, '_>| -> BTreeSet<String> {
        s.table.iter().map(|&(_, at)| s.describe(at)).collect()
    };
    sets(&mut p, &functions(a), &functions(b));
    p
}

/// The module's own globals, by name (by index, where nothing names them).
fn globals(a: &Side<'_, '_>, b: &Side<'_, '_>, o: &Options) -> Part {
    let mut p = Part::new("globals", "Globals", o.rows);
    let read = |s: &Side<'_, '_>| -> BTreeMap<String, String> {
        let Some(m) = s.image.wasm() else {
            return BTreeMap::new();
        };
        let names: BTreeMap<u32, String> = m
            .names(NAME_GLOBAL)
            .iter()
            .map(|n| (n.index, text(n.name)))
            .collect();
        let of = |i: u32| {
            names
                .get(&i)
                .cloned()
                .unwrap_or_else(|| format!("global {i}"))
        };
        m.globals()
            .iter()
            .map(|g| {
                let kind = match g.value_type {
                    0x7F => "i32".into(),
                    0x7E => "i64".into(),
                    0x7D => "f32".into(),
                    0x7C => "f64".into(),
                    0x7B => "v128".into(),
                    other => format!("type {other:#x}"),
                };
                // (An address, by what is there.)
                let number = |v: u64| match WASM_MEMORY.checked_add(v) {
                    Some(at) if v != 0 && s.names.all_at(at).is_some() => {
                        format!("{v} ({})", s.names.describe(at))
                    }
                    _ => v.to_string(),
                };
                let value = match g.init {
                    Init::I32(v) => number(v.cast_unsigned().into()),
                    Init::I64(v) => number(v.cast_unsigned()),
                    Init::Global(i) => of(i),
                    Init::Other => "computed".into(),
                };
                let mutable = if g.mutable { ", mutable" } else { "" };
                (of(g.index), format!("{kind}{mutable}, {value}"))
            })
            .collect()
    };
    let (x, y) = (read(a), read(b));
    for (name, u) in &x {
        match y.get(name) {
            None => p.add(format!("{name}: only in a ({u})")),
            Some(v) if u != v => p.add(format!("{name}: {u} | {v}")),
            _ => {}
        }
    }
    for (name, v) in &y {
        if !x.contains_key(name) {
            p.add(format!("{name}: only in b ({v})"));
        }
    }
    p
}

/// The custom sections: what each says, but for those that name things or
/// describe the program for a debugger, which the other parts read.
fn custom(a: &Side<'_, '_>, b: &Side<'_, '_>, o: &Options) -> Part {
    let mut p = Part::new("custom", "Custom sections", o.rows);
    let read = |s: &Side<'_, '_>| -> BTreeMap<String, Vec<u8>> {
        let Some(m) = s.image.wasm() else {
            return BTreeMap::new();
        };
        m.sections()
            .iter()
            .filter(|x| x.id == SECTION_CUSTOM)
            .filter(|x| {
                x.name != b"name"
                    && x.name != b"linking"
                    && !x.name.starts_with(b".debug_")
                    && !x.name.starts_with(b"reloc.")
            })
            .map(|x| {
                let end = x.contents_offset.saturating_add(x.contents_size);
                let range = || {
                    let start = usize::try_from(x.data_offset).ok()?;
                    m.data().get(start..usize::try_from(end).ok()?)
                };
                (text(x.name), range().unwrap_or(&[]).to_vec())
            })
            .collect()
    };
    let (x, y) = (read(a), read(b));
    // What a section says, if it is of text: the strings among its bytes
    // (each after its length); else its bytes.
    let shown = |b: &[u8]| -> String {
        const MOST: usize = 256;
        let words: Vec<String> = b
            .split(|&c| !(0x20..0x7F).contains(&c))
            .filter(|w| w.len() > 1)
            .map(text)
            .collect();
        let whole = if words.is_empty() {
            hex(b)
        } else {
            words.join(" ")
        };
        if whole.len() > MOST {
            let cut: String = whole.chars().take(MOST).collect();
            format!("{cut}... ({} bytes)", b.len())
        } else {
            whole
        }
    };
    for (name, u) in &x {
        match y.get(name) {
            None => p.add(format!("{name}: only in a ({} bytes)", u.len())),
            // (Differing because the builds do: noted among the headers.)
            Some(v) if u != v && name == "build_id" => {}
            Some(v) if u != v => p.add(format!("{name}: {} | {}", shown(u), shown(v))),
            _ => {}
        }
    }
    for (name, v) in &y {
        if !x.contains_key(name) {
            p.add(format!("{name}: only in b ({} bytes)", v.len()));
        }
    }
    p
}

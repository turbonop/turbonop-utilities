//! `hexcavator data`: a datum of an image, its bytes and, from its debug information, its
//! value read as its type: each member, element, and pointer (named by
//! the symbol it points into), and the slots the image's base relocations
//! say hold addresses.

use crate::options::{self, Arguments, OptionSpec, Outcome};
use std::fmt::Write as _;
use std::path::PathBuf;

use serde_json::{Value as Json, json};
use turbonop_debuginfo::value::{self, Value};
use turbonop_program::data::AddressNames;

pub(crate) const ABOUT: &str = "\
A datum of an image (a variable, a string, a table): its bytes, and its
value read as its type (from its PDB or DWARF): each base, member
(bitfields by bit), element, and pointer, with the symbol each pointer
points into; and the slots the loader writes addresses into (base
relocations, dynamic relocations, fixups).";

pub(crate) const OPTIONS: &[OptionSpec] = &[
    options::DEBUG,
    options::value(&["max"], "<size>", "the most of it to read (default 1M)"),
    options::value(
        &["limit", "n"],
        "<n>",
        "the most elements to show of each array (default 256; 0: all, and all of each string, whose first 512 characters are shown otherwise)",
    ),
    options::JSON,
];

/// How much of a datum to read, at most.
const DEFAULT_MAX: u64 = 1 << 20;

/// How many elements of an array to show, at most.
const DEFAULT_ELEMENTS: usize = 256;

struct Options {
    image: PathBuf,
    name: String,
    pdb: Option<PathBuf>,
    max: u64,
    /// The most elements of an array: `None` for all.
    elements: Option<usize>,
    json: bool,
}

pub(crate) fn run(args: &Arguments, slice: turbonop_macho::SliceChoice) -> Outcome {
    let (image, name) = args.image_with("name")?;
    let max = match args.value("max") {
        None => DEFAULT_MAX,
        Some(v) => match turbonop_size::rollup::Threshold::parse(v) {
            Some(turbonop_size::rollup::Threshold::Bytes(b)) if b > 0 => b as u64,
            _ => {
                return Err(options::misused(format!(
                    "--max needs a size (4096, 64k, 1M), not '{v}'"
                )));
            }
        },
    };
    let o = Options {
        image,
        name: name.to_string(),
        pdb: args.path("debug"),
        max,
        elements: match args.number("limit")? {
            None => Some(DEFAULT_ELEMENTS),
            Some(0) => None,
            some => some,
        },
        json: args.has("json"),
    };
    Ok(crate::out::print(report(&o, slice)?.as_bytes()))
}

fn report(o: &Options, slice: turbonop_macho::SliceChoice) -> Result<String, String> {
    let opened = turbonop_program::Opened::open_with(&o.image, o.pdb.as_deref(), slice)?;
    let program = opened.program()?;
    let d = program.datum(&o.name, o.max, o.elements)?;
    let names = program.address_names()?;
    let read = d.bytes.len() as u64;
    if o.json {
        let mut j = json!({
            "name": d.name,
            "kind": format!("{:?}", d.kind).to_lowercase(),
            "rva": format!("{:#x}", d.rva),
            "address": format!("{:#x}", d.address),
            "section": d.section,
            "size": d.size,
            "fileSize": d.file_size,
            "read": read,
            "bytes": d.bytes.iter().map(|b| format!("{b:02x}")).collect::<String>(),
            "pointers": d.pointers.iter().map(|p| json!({
                "offset": p.offset,
                "size": p.size,
                "target": format!("{:#x}", p.target),
                "name": p.name,
            })).collect::<Vec<_>>(),
            "value": Json::Null,
        });
        if let Some(v) = &d.value {
            j["value"] = value_json(v, &names);
        }
        let mut s = serde_json::to_string_pretty(&j).unwrap_or_default();
        s.push('\n');
        return Ok(s);
    }
    let mut out = String::new();
    let _ = writeln!(
        out,
        "{}  ({} bytes{} at {:#x}, {})",
        d.name,
        d.size,
        if d.file_size < d.size {
            format!(", {} in the file", d.file_size)
        } else {
            String::new()
        },
        d.address,
        d.section
    );
    match &d.value {
        Some(v) => {
            out.push('\n');
            value_text(v, &names, 0, &mut out);
        }
        None => out.push_str("(no type: its bytes only)\n"),
    }
    out.push('\n');
    hex_text(&d.bytes, d.address, &mut out);
    if !d.pointers.is_empty() {
        let _ = writeln!(out, "\npointers (base relocations):");
        for p in &d.pointers {
            let _ = writeln!(
                out,
                "  +{:<6x} {:#x}  {}",
                p.offset,
                p.target,
                p.name.as_deref().unwrap_or("")
            );
        }
    }
    if read < d.size {
        let _ = writeln!(
            out,
            "\n(the first {read} of {} bytes; --max reads more)",
            d.size
        );
    }
    Ok(out)
}

fn value_json(v: &Value, names: &AddressNames) -> Json {
    let mut j = json!({
        "name": v.name,
        "type": v.type_name,
        "kind": v.kind.label(),
        "offset": v.offset,
        "size": v.size,
        "text": v.text,
    });
    if let Some((pos, len)) = v.bits {
        j["bits"] = json!([pos, len]);
    }
    if let Some(p) = v.pointer {
        j["target"] = Json::from(names.name(p));
    }
    if !v.children.is_empty() {
        j["children"] = Json::Array(v.children.iter().map(|c| value_json(c, names)).collect());
    }
    if v.elided > 0 {
        j["elided"] = Json::from(v.elided);
    }
    j
}

fn value_text(v: &Value, names: &AddressNames, depth: usize, out: &mut String) {
    let indent = "  ".repeat(depth);
    let label = if v.kind == value::ValueKind::Padding {
        "(padding)".to_string()
    } else if v.name.is_empty() {
        v.type_name.clone()
    } else {
        v.name.clone()
    };
    let mut text = v.text.clone();
    if let Some(p) = v.pointer
        && let Some(n) = names.name(p)
    {
        text = format!("{text} {n}");
    }
    let bits = v.bits.map_or(String::new(), |(p, l)| format!(":{l}@{p}"));
    let ty = if v.name.is_empty() || v.type_name.is_empty() {
        String::new()
    } else {
        format!("  ({})", v.type_name)
    };
    let _ = writeln!(
        out,
        "{:>6x}  {indent}{label}{bits}{}{ty}",
        v.offset,
        if text.is_empty() {
            String::new()
        } else {
            format!(" = {text}")
        }
    );
    for c in &v.children {
        value_text(c, names, depth + 1, out);
    }
    if v.elided > 0 {
        let _ = writeln!(
            out,
            "{:>6}  {indent}  … {} more (--limit 0 shows all)",
            "", v.elided
        );
    }
}

/// As a debugger shows memory: 16 bytes a line, their address, and as text.
fn hex_text(bytes: &[u8], address: u64, out: &mut String) {
    for (i, chunk) in bytes.chunks(16).enumerate() {
        let hex: Vec<String> = chunk.iter().map(|b| format!("{b:02x}")).collect();
        let text: String = chunk
            .iter()
            .map(|&b| {
                if (0x20..0x7F).contains(&b) {
                    b as char
                } else {
                    '.'
                }
            })
            .collect();
        let (a, b) = hex.split_at(hex.len().min(8));
        let _ = writeln!(
            out,
            "{:016x}  {:<23}  {:<23}  {text}",
            address + i as u64 * 16,
            a.join(" "),
            b.join(" ")
        );
    }
}

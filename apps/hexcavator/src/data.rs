//! `hexcavator data`: a datum of an image, its bytes and, from its debug information, its
//! value read as its type: each member, element, and pointer (named by
//! the symbol it points into), and the slots the image's base relocations
//! say hold addresses.

use std::fmt::Write as _;

use turbonop_debuginfo::value::ValueKind;
use turbonop_explore::Session;
use turbonop_explore::data::{self, Request, Response, Value};

use crate::options::{self, Arguments, OptionSpec, Outcome};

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

pub(crate) fn run(args: &Arguments, slice: turbonop_macho::SliceChoice) -> Outcome {
    let (image, name) = args.image_with("name")?;
    let max = match args.value("max") {
        None => data::DEFAULT_MOST_BYTES,
        Some(v) => match turbonop_size::rollup::Threshold::parse(v) {
            Some(turbonop_size::rollup::Threshold::Bytes(b)) if b > 0 => b as u64,
            _ => {
                return Err(options::misused(format!(
                    "--max needs a size (4096, 64k, 1M), not '{v}'"
                )));
            }
        },
    };
    let elements = match args.number("limit")? {
        None => Some(data::DEFAULT_ELEMENTS),
        Some(0) => None,
        some => some,
    };
    let request = Request {
        image: &image,
        debug: args.debug(),
        name,
        most_bytes: max,
        elements,
    };
    let datum = data::compute(&Session::new(slice), &request)?;
    crate::out::note(datum.note.as_deref());
    crate::out::answer(args, datum, text)
}

fn text(d: &Response) -> String {
    let mut out = String::new();
    let _ = writeln!(
        out,
        "{}  ({} bytes{} at {}, {})",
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
            value_text(v, 0, &mut out);
        }
        None => out.push_str("(no type: its bytes only)\n"),
    }
    out.push('\n');
    hex_text(&d.bytes, d.address.0, &mut out);
    if !d.pointers.is_empty() {
        let _ = writeln!(out, "\npointers (base relocations):");
        for p in &d.pointers {
            let _ = writeln!(
                out,
                "  +{:<6x} {}  {}",
                p.offset,
                p.target,
                p.name.as_deref().unwrap_or("")
            );
        }
    }
    if d.read < d.size {
        let _ = writeln!(
            out,
            "\n(the first {} of {} bytes; --max reads more)",
            d.read, d.size
        );
    }
    out
}

fn value_text(v: &Value, depth: usize, out: &mut String) {
    let indent = "  ".repeat(depth);
    let label = if v.kind == ValueKind::Padding {
        "(padding)".to_string()
    } else if v.name.is_empty() {
        v.type_name.clone()
    } else {
        v.name.clone()
    };
    let mut text = v.text.clone();
    if let Some(n) = &v.target {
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
        value_text(c, depth + 1, out);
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

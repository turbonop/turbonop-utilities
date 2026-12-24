//! `hexcavator data`: what is at an address, or a datum of an image, its bytes and, from its debug information, its
//! value read as its type: each member, element, and pointer (named by
//! the symbol it points into), and the slots the image's base relocations
//! say hold addresses.

use std::fmt::Write as _;

use turbonop_debuginfo::value::ValueKind;
use turbonop_explore::data::{self, Request, Response, Value};
use turbonop_explore::{Address, Session};

use crate::options::{self, Arguments, OptionSpec, Outcome};

pub(crate) const ABOUT: &str = "\
A datum of an image (a variable, a string, a table): its bytes, and its
value read as its type (from its PDB or DWARF): each base, member
(bitfields by bit), element, and pointer, with the symbol each pointer
points into; and the slots the loader writes addresses into (base
relocations, dynamic relocations, fixups).

By an address (0x..., as `hexcavator at` takes it; in a WebAssembly module,
one in its linear memory), it is the datum around it, with what refers to it;
or, where nothing names one (a stripped image's data), what is there: its
bytes, to the end of the text it begins or up to the next thing with a name
(the first 256, unless --max says more), and the text and addresses recognized
in them. An image without relocations doesn't say which of its words are
addresses: those that are one in the image are given as likely.";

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

pub(crate) fn run(args: &Arguments, session: &Session) -> Outcome {
    let (image, name) = args.image_with("name")?;
    let max = match args.value("max") {
        None => None,
        Some(v) => match turbonop_size::rollup::Threshold::parse(v) {
            Some(turbonop_size::rollup::Threshold::Bytes(b)) if b > 0 => Some(b as u64),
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
    let datum = data::compute(session, &request)?;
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
        None if d.kind == "unnamed" => out.push_str("(nothing names it: its bytes only)\n"),
        None => out.push_str("(no type: its bytes only)\n"),
    }
    if let Some(at) = &d.at {
        if at.offset > 0 {
            let _ = writeln!(
                out,
                "{} is {:#x} into it",
                Address(d.address.0.wrapping_add(at.offset)),
                at.offset
            );
        }
        referrers_text(at, &mut out);
    }
    out.push('\n');
    hex_text(&d.bytes, d.address.0, &mut out);
    if !d.pointers.is_empty() {
        // (One image's are all recorded, or none are.)
        let how = if d.pointers[0].likely {
            "likely: its words that are addresses in the image, which doesn't record them"
        } else {
            "base relocations"
        };
        let _ = writeln!(out, "\npointers ({how}):");
        for p in &d.pointers {
            let what = match (&p.name, &p.text) {
                (Some(name), _) => name.clone(),
                (None, Some(text)) => format!("{text:?}"),
                (None, None) => String::new(),
            };
            let line = format!("  +{:<6x} {}  {what}", p.offset, p.target);
            let _ = writeln!(out, "{}", line.trim_end());
        }
    }
    if !d.text.is_empty() {
        let _ = writeln!(out, "\ntext:");
        for t in &d.text {
            let wide = if t.encoding == "UTF-8" {
                ""
            } else {
                "  (UTF-16)"
            };
            let _ = writeln!(out, "  +{:<6x} {:?}{wide}", t.offset, t.text);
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

/// What refers to it.
fn referrers_text(at: &data::At, out: &mut String) {
    match &at.referrers_unknown {
        Some(why) => {
            let _ = writeln!(out, "\nwhat refers to it isn't known: {why}");
        }
        None if at.referrers.is_empty() => {
            out.push_str("\nnothing found refers to it\n");
        }
        None => {
            out.push_str("\nwhat refers to it:\n");
            for r in &at.referrers {
                let _ = writeln!(out, "  {} {}", r.name, r.edge);
            }
        }
    }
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

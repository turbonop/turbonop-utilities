//! `hexcavator data`: a datum of an image, or what is at an address: its
//! bytes and, from its debug information, its value read as its type: each member, element, and pointer (named by
//! the symbol it points into), and the slots the image's base relocations
//! say hold addresses.

use std::fmt::Write as _;

use turbonop_debuginfo::value::ValueKind;
use turbonop_explore::data::{self, Request, Response, Value};
use turbonop_explore::{Address, Session};

use crate::options::{self, Arguments, OptionSpec, Outcome};
use crate::out::num;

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
    options::value(
        &["max"],
        "<size>",
        "the most of it to read (default 1M; 0: all)",
    ),
    options::value(
        &["limit", "n"],
        "<n>",
        "the most elements to show of each array (default 256; 0: all, and all of each string, whose first 512 characters are shown otherwise)",
    ),
    options::JSON,
];

pub(crate) fn run(args: &Arguments, session: &Session) -> Outcome {
    let (image, name) = args.image_with("name")?;
    let max = args.size("max")?.map(|most| most as u64);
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
    crate::out::notes(&datum.notes);
    crate::out::answer(args, datum, text)
}

fn text(d: &Response) -> String {
    let mut out = String::new();
    let _ = writeln!(
        out,
        "{}  ({} bytes{} at {}, {})",
        d.name,
        d.vm,
        if d.file < d.vm {
            format!(", {} in the file", d.file)
        } else {
            String::new()
        },
        d.address,
        d.section
    );
    if let Some(ir) = &d.ir {
        let _ = writeln!(out, "\n{ir}");
    }
    match &d.decoded {
        _ if d.ir.is_some() => {}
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
            let line = format!("  +{:<#8x} {}  {what}", p.offset, p.target);
            let _ = writeln!(out, "{}", line.trim_end());
        }
    }
    if !d.strings.is_empty() {
        let _ = writeln!(out, "\ntext:");
        for t in &d.strings {
            let wide = if t.encoding == "utf-8" {
                ""
            } else {
                "  (UTF-16)"
            };
            let _ = writeln!(out, "  +{:<#8x} {:?}{wide}", t.offset, t.text);
        }
    }
    if d.read < d.vm {
        let _ = writeln!(
            out,
            "\n(the first {} of {} bytes; --max reads more)",
            num(d.read),
            num(d.vm)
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
    if let Some(n) = &v.target_name {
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

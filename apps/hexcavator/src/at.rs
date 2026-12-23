//! `hexcavator at`: what is at an address of an image, or an offset in a
//! file.

use std::fmt::Write as _;

use turbonop_explore::Session;
use turbonop_explore::at::{self, Name, Range, Request, Response};

use crate::options::{self, Arguments, OptionSpec, Outcome};

pub(crate) const ABOUT: &str = "\
What is at an address: its section, symbol, object, and library (and COFF
group, or segment), each with where it begins and ends, and every name the
symbol there has. An address is hexadecimal (0x optional): relative to the
image's start, as `hexcavator symbols` gives it; or, if nothing is there,
as the image's tools show it, with its preferred base added. (A WebAssembly
module's sections have no addresses in its memory: where they begin and end
is given in the file.)";

pub(crate) const OPTIONS: &[OptionSpec] = &[
    options::flag(
        &["file"],
        "it is an offset in the file, not an address (of any file: an object or a library too)",
    ),
    options::DEBUG,
    options::JSON,
];

pub(crate) fn run(args: &Arguments, slice: turbonop_macho::SliceChoice) -> Outcome {
    let (image, address) = args.image_with("address")?;
    let address = turbonop_program::addresses::hexadecimal(address)
        .ok_or_else(|| options::misused(format!("'{address}' is not a hexadecimal address")))?;
    let request = Request {
        image: &image,
        debug: args.debug(),
        address,
        in_file: args.has("file"),
    };
    let found = at::compute(&Session::new(slice), &request)?;
    crate::out::note(found.note.as_deref());
    crate::out::answer(args, found, text)
}

fn text(found: &Response) -> String {
    let mut out = match found.offset {
        Some(offset) if offset != found.address => {
            format!("{} ({offset} in the file):\n", found.address)
        }
        _ => format!("{}:\n", found.address),
    };
    for (source, range) in &found.sources {
        let Range { label, start, end } = range;
        let _ = writeln!(out, "  {:<13} {label}  [{start}, {end})", source.name());
    }
    // (The symbols source has one of them.)
    if found.symbols.len() > 1 {
        let _ = writeln!(out, "  every name of the symbol:");
        for Name { name, kind, folded } in &found.symbols {
            let folded = if *folded { ", folded" } else { "" };
            let _ = writeln!(out, "    {name}  ({kind}{folded})");
        }
    }
    out
}

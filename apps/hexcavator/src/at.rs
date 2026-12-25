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
image's start (`rva` in what other commands give); or, if nothing is there,
as the image's tools show it, with its preferred base added (`address`). (A
WebAssembly module's sections have no addresses in its memory: where they
begin and end is given in the file.)";

pub(crate) const OPTIONS: &[OptionSpec] = &[
    options::flag(
        &["file-offset"],
        "it is an offset in the file, not an address (of any file: an object or a library too)",
    ),
    options::DEBUG,
    options::ARCHIVE,
    options::JSON,
];

pub(crate) fn run(args: &Arguments, session: &Session) -> Outcome {
    let (image, address) = args.image_with("address")?;
    let address = turbonop_program::addresses::hexadecimal(address)
        .ok_or_else(|| options::misused(format!("'{address}' is not a hexadecimal address")))?;
    let request = Request {
        image: &image,
        debug: args.debug(),
        address,
        in_file: args.has("file-offset"),
    };
    let found = at::compute(session, &request)?;
    crate::out::notes(&found.notes);
    crate::out::answer(args, found, text)
}

fn text(found: &Response) -> String {
    let mut out = match (found.address, found.rva, found.file_offset) {
        (Some(at), Some(rva), None) if at != rva => format!("{at} (relative: {rva}):\n"),
        (Some(at), _, None) => format!("{at}:\n"),
        (Some(at), _, Some(offset)) => format!("{at} ({offset:#x} in the file):\n"),
        (None, _, offset) => format!("{:#x} in the file:\n", offset.unwrap_or_default()),
    };
    for range in &found.ranges {
        let Range {
            data_source: by,
            name,
            start,
            end,
        } = range;
        let _ = writeln!(out, "  {:<13} {name}  [{start}, {end})", by.name());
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

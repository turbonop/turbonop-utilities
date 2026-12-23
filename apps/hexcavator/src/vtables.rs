//! `hexcavator vtables`: an image's virtual function tables, each slot named
//! by the function it points to (see `turbonop_program::vtables`).

use std::fmt::Write as _;

use turbonop_explore::Session;
use turbonop_explore::vtables::{self, Request, Table};

use crate::options::{self, Arguments, OptionSpec, Outcome};

pub(crate) const ABOUT: &str = "\
An image's virtual function tables (MSVC's `vftable's, and the `vtable
for X' of the C++ ABI every other platform has), with each slot's offset,
the address it holds, and the function there, by name: the interface a
class implements, in order. Given text, only the tables whose names hold
it. A class with several bases has a table for each that has virtual
functions of its own.

With no symbol to name it (in a stripped image), a table is found and
named by its class's type information, if it was compiled with any
(-frtti; MSVC's /GR), and its length is inferred.

MSVC's slots are read from the image's base relocations, so a table needs
only its public symbol (a stripped PDB's): its length is then inferred, as
the slots that follow it holding addresses in code, up to the next
table. With RTTI (/GR), the slot before each table points to its
class's locator, which names it: a table with no symbol (a lambda's
std::function's, which a stripped PDB leaves out) is found and named by its
RTTI (shown as such), and the table before it ends there. Without RTTI, an
inferred length is at most the table's: a table with no symbol right after
it reads as more of it. A slot whose function was folded with others
(/OPT:ICF) names the table's class's names first; when more than one is
left, it is one of them.";

pub(crate) const OPTIONS: &[OptionSpec] = &[
    options::DEBUG,
    options::flag(
        &["all"],
        "every name at each slot's address, the other classes' too",
    ),
    options::JSON,
];

pub(crate) fn run(args: &Arguments, slice: turbonop_macho::SliceChoice) -> Outcome {
    let (image, text) = args.image_and("text")?;
    let request = Request {
        image: &image,
        debug: args.debug(),
        text,
    };
    let found = vtables::compute(&Session::new(slice), &request)?;
    crate::out::note(found.note.as_deref());
    let all = args.has("all");
    crate::out::answer(args, found, |found| {
        let mut out = String::new();
        for t in &found.tables {
            table(&mut out, t, all);
        }
        let _ = writeln!(out, "({} tables)", found.tables.len());
        out
    })
}

fn table(out: &mut String, t: &Table, all: bool) {
    let length = if t.sized {
        ""
    } else {
        ", length inferred: at most"
    };
    let rtti = if t.by_rtti { ", named by its RTTI" } else { "" };
    // (MSVC's name says which base; one of an Itanium class's tables has
    // the name of all of them.)
    let base = match &t.for_base {
        Some(b) if !t.name.contains("{for ") => format!(" for {b}"),
        _ => String::new(),
    };
    let _ = writeln!(
        out,
        "{}{base}  ({}, {}, {} slots{length}{rtti})",
        t.name,
        t.address,
        t.section,
        t.slots.len()
    );
    for a in &t.aliases {
        let _ = writeln!(out, "  also {a}");
    }
    for (i, s) in t.slots.iter().enumerate() {
        // (An import's address is the loader's to find.)
        let target = s
            .target
            .map_or_else(|| "(imported)".to_string(), |t| t.to_string());
        let head = format!("  {i:>3}  +{:<5x} {target}", s.offset);
        let shown_names: &[String] = if all || s.own == 0 {
            &s.names
        } else {
            &s.names[..s.own]
        };
        match shown_names {
            [] => {
                let _ = writeln!(out, "{head}  (no name)");
            }
            [one] => {
                let _ = writeln!(out, "{head}  {one}");
            }
            many if all => {
                let _ = writeln!(
                    out,
                    "{head}  {} names ({} of its class):",
                    many.len(),
                    s.own
                );
                for n in many {
                    let _ = writeln!(out, "{:>w$}{n}", "", w = head.len() + 4);
                }
            }
            many => {
                let _ = writeln!(out, "{head}  one of {}:", many.len());
                for n in many {
                    let _ = writeln!(out, "{:>w$}{n}", "", w = head.len() + 4);
                }
            }
        }
    }
    out.push('\n');
}

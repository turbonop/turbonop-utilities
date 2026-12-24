//! `hexcavator relocations`: what the loader patches when it loads an image,
//! and what that costs.

use std::fmt::Write as _;
use std::path::Path;

use turbonop_explore::Session;
use turbonop_explore::relocations::{self, Request, Response, SymbolsFrom};

use crate::options::{self, Arguments, OptionSpec, Outcome};
use crate::out::num;

pub(crate) const ABOUT: &str = "\
What the loader patches when it loads an image (ELF's dynamic relocations,
packed RELR ones too; PE's base relocations; Mach-O's rebases and binds),
and what each costs: its share of the table it's in. By table, by type,
by the section and the data each patches (the data from the debug
information's symbols, or else the image's own symbols, and the functions
its unwind data and pointers show), and by what each points to.";

pub(crate) const OPTIONS: &[OptionSpec] = &[
    options::DEBUG,
    options::flag(
        &["list"],
        "every relocation: where, its type, and what it points to",
    ),
    options::LIMIT,
    options::JSON,
];

pub(crate) fn run(args: &Arguments, session: &Session) -> Outcome {
    let request = Request {
        image: Path::new(args.one("image")?),
        debug: args.debug(),
        limit: args.limit()?,
        list: args.has("list"),
    };
    let found = relocations::compute(session, &request)?;
    crate::out::notes(&found.notes);
    crate::out::answer(args, found, text)
}

fn text(r: &Response) -> String {
    let mut out = String::new();
    if r.relocation_count == 0 {
        out.push_str("No relocations: the loader patches nothing.\n");
        return out;
    }
    let _ = writeln!(
        out,
        "{} relocations, {} bytes in {} table{}:",
        num(r.relocation_count),
        num(r.size),
        r.tables.len(),
        if r.tables.len() == 1 { "" } else { "s" }
    );
    let _ = writeln!(
        out,
        "  {:>12}  {:>9}  {:>9}  table",
        "bytes", "entries", "each"
    );
    for t in &r.tables {
        let each = if t.entry_count == 0 {
            0.0
        } else {
            t.size as f64 / t.entry_count as f64
        };
        let _ = writeln!(
            out,
            "  {:>12}  {:>9}  {:>9.2}  {}",
            num(t.size),
            num(t.entry_count),
            each,
            t.name
        );
    }
    let by_symbol = match r.symbols_from {
        SymbolsFrom::Debug => "By the data (or code) each patches",
        SymbolsFrom::Image => {
            "By the data (or code) each patches (as the image's own symbols name it; a sub_ name is of a function nothing names)"
        }
    };
    for (title, rows, count) in [
        ("By type", &r.types, r.type_count),
        ("By the section each patches", &r.sections, r.section_count),
        (by_symbol, &r.symbols, r.symbol_count),
        ("By what each points to", &r.targets, r.target_count),
    ] {
        let _ = writeln!(out, "\n{title}:");
        let _ = writeln!(out, "  {:>12}  {:>9}  name", "bytes", "count");
        for row in rows {
            let _ = writeln!(
                out,
                "  {:>12}  {:>9}  {}",
                num(row.size),
                num(row.count),
                row.name
            );
        }
        crate::out::more(&mut out, rows.len(), count);
    }
    if let Some(list) = &r.relocations {
        let _ = writeln!(out, "\nEvery relocation:");
        for x in list {
            let _ = writeln!(
                out,
                "  {:#012x}  {:<24}  {}{}",
                x.rva.0,
                x.kind,
                x.target.map_or_else(String::new, |t| format!("{t} ")),
                x.to.as_deref().unwrap_or_default()
            );
        }
    }
    out
}

//! `hexcavator vtables`: an image's virtual function tables, each slot named
//! by the function it points to (see `turbonop_program::vtables`).

use std::collections::HashSet;
use std::fmt::Write as _;

use turbonop_explore::vtables::{self, Request, Response, Table};
use turbonop_explore::{Address, Session};

use crate::options::{self, Arguments, OptionSpec, Outcome};

pub(crate) const ABOUT: &str = "\
An image's virtual function tables (MSVC's `vftable's, and the `vtable
for X' of the C++ ABI every other platform has), with each slot's offset,
the address it holds, and the function there, by name: the interface a
class implements, in order. A class with several bases has a table for each
that has virtual functions of its own.

A Rust type's table for a trait (`<T as Trait>::{vtable}') says its objects'
size and alignment, and has what drops one, then the trait's methods, those
of the traits above it among them. Full debug information (debuginfo=2)
names it; without, it is found by what is in it, which doesn't say the
trait (`<T as _>::{vtable}').

What .NET compiled ahead of time (Native AOT) has a method table for each
type, with its base types' virtual methods first. A method that nothing can
call has no code: its slot is empty.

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
(/OPT:ICF) has the names that are of the table's class: when there are
several, it is one of them. When none is, its function's names are listed
once, after the tables.";

pub(crate) const OPTIONS: &[OptionSpec] = &[
    options::DEBUG,
    options::flag(
        &["all"],
        "every name of each slot's function, the other classes' too",
    ),
    options::FILTER,
    options::LIMIT,
    options::JSON,
];

pub(crate) fn run(args: &Arguments, session: &Session) -> Outcome {
    let request = Request {
        image: args.one("image")?.as_ref(),
        debug: args.debug(),
        filter: args.value("filter"),
        limit: args.limit()?,
    };
    let found = vtables::compute(session, &request)?;
    crate::out::notes(&found.notes);
    let all = args.has("all");
    crate::out::answer(args, found, |found| {
        let mut out = String::new();
        for t in &found.tables {
            table(&mut out, t, all);
        }
        functions(&mut out, found, all);
        let tables = crate::out::counted(found.table_count, "table", "tables");
        match found.table_count - found.tables.len() {
            0 => writeln!(out, "({tables})"),
            more => writeln!(
                out,
                "({tables}: {} more; --limit 0 lists all)",
                crate::out::num(more)
            ),
        }
        .unwrap_or_default();
        out
    })
}

/// The functions of several names that slots refer to: each once, as one
/// with nothing in it can be in thousands of slots, by thousands of names.
fn functions(out: &mut String, found: &Response, all: bool) {
    let unsure: HashSet<Address> = found
        .tables
        .iter()
        .flat_map(|t| &t.slots)
        .filter(|s| all || s.own_names.is_empty())
        .filter_map(|s| s.target)
        .collect();
    let mut shown = found
        .functions
        .iter()
        .filter(|f| unsure.contains(&f.address))
        .peekable();
    if shown.peek().is_none() {
        return;
    }
    out.push_str("Functions of several names (identical ones, folded into one):\n");
    for f in shown {
        let _ = writeln!(out, "  {}  {} names:", f.address, f.names.len());
        for n in &f.names {
            let _ = writeln!(out, "      {n}");
        }
    }
    out.push('\n');
}

fn table(out: &mut String, t: &Table, all: bool) {
    let length = match (t.sized, t.instance) {
        (true, _) => "",
        (false, None) if t.by_use => ", at most: likely a table, by what holds its address",
        (false, None) => ", length inferred: at most",
        (false, Some(_)) => ", found by what is in it: at least",
    };
    let how = if t.by_rtti { ", named by its RTTI" } else { "" };
    let object = t.instance.map_or_else(String::new, |o| {
        let drops = if o.drops { "" } else { ", nothing to drop" };
        format!(", of {} bytes aligned to {}{drops}", o.size, o.align)
    });
    // (MSVC's name says which base; one of an Itanium class's tables has
    // the name of all of them.)
    let base = match &t.for_base {
        Some(b) if t.instance.is_none() && !t.name.contains("{for ") => format!(" for {b}"),
        _ => String::new(),
    };
    let _ = writeln!(
        out,
        "{}{base}  ({}, {}, {}{length}{how}{object})",
        t.name,
        t.address,
        t.section,
        crate::out::counted(t.slots.len(), "slot", "slots"),
    );
    for a in &t.aliases {
        let _ = writeln!(out, "  also {a}");
    }
    for (i, s) in t.slots.iter().enumerate() {
        // (An import's address is the loader's to find.)
        let none = if s.name_count == 0 {
            "(empty)"
        } else if s.undefined {
            "(undefined)"
        } else {
            "(imported)"
        };
        let target = s.target.map_or_else(|| none.to_string(), |t| t.to_string());
        let head = format!("  {i:>3}  +{:<#6x} {target}", s.offset);
        let width = head.len() + 4;
        // (With several, the functions' own list has them.)
        let others = s.name_count - s.own_names.len();
        let _ = match (&s.name, &*s.own_names, s.name_count) {
            (Some(name), _, _) => writeln!(out, "{head}  {name}"),
            (None, [], 0) if s.target.is_none() => writeln!(out, "{head}"),
            (None, [], 0) => writeln!(out, "{head}  (no name)"),
            (None, [], count) => writeln!(out, "{head}  one of {count} names, below"),
            (None, own, _) => {
                let _ = writeln!(out, "{head}  one of {}:", own.len());
                own.iter()
                    .try_for_each(|n| writeln!(out, "{:width$}{n}", ""))
            }
        };
        if all && !s.own_names.is_empty() && others > 0 {
            let names = crate::out::counted(others, "name", "names");
            let _ = writeln!(out, "{:width$}(and {names} of other classes, below)", "");
        }
    }
    out.push('\n');
}

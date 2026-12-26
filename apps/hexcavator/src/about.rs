//! `hexcavator about`: everything known about one function or datum of an
//! image. Where it is (section, COFF group, compiland, library, source
//! line), its size, the names identical code folding merged with it, the
//! functions inlined into it, what its class says of it (virtual, pure,
//! static), and what PGO's training counted of it; or, if it isn't in the
//! image, why: inlined wherever it is called, or never kept.

mod difference;

use crate::options::{self, Arguments, OptionSpec, Outcome};
use crate::out::num;
use std::fmt::Write as _;

use turbonop_explore::Session;
use turbonop_explore::about::{self, Absent, Pgo, Present, Request, Response, What, Why};
use turbonop_explore::inlines::Copies;

pub(crate) const ABOUT: &str = "\
Everything known about one function or datum (by its name as the symbols
give it, or without its parameters if just one has that; or by an address
in it), from the image and its debug information (a PDB, or DWARF):

- where it is: its section and COFF group (and what each holds), its
  compiland and library, and the source line it is defined at;
- its size, and its code's blocks (a function PGO split);
- the names identical code folding merged with it, or the one it was
  merged into;
- the functions inlined into it, by the bytes their copies take; and its
  own copies inlined into others;
- what its class says of it: virtual (introduced or overriding), pure,
  static;
- what PGO's training counted of it (a PDB's: whether PGO optimized it,
  for speed or size, and how often it ran).

A name the image has no symbol of (or that could be any of several) is
explained, by what is known of it: which names it could be; inlined (its
copies, and where); dropped or folded by the linker, where DWARF shows it;
another library's, which the image imports or forwards; declared by a
class, with no code; a type; or not in the debug information at all, with
the names like it. What the image and its debug information can't say of it
is said, not guessed: a PDB doesn't record what the linker removed.

With a base: it before and after: its size, address, section, group,
compiland, library, and source line, each if it isn't what it was; its
code's lines that differ, addresses left out (else what it refers to that
has another name); or a datum's bytes and pointers that differ.";

pub(crate) const OPTIONS: &[OptionSpec] = &[
    options::DEBUG,
    options::ARCHIVE,
    options::BASE_DEBUG,
    options::LIMIT,
    options::JSON,
];

pub(crate) fn run(args: &Arguments, session: &Session) -> Outcome {
    let (image, name) = args.image_with("name")?;
    if let Some(base) = args.one_base()? {
        return difference::run(args, &image, name, &base, session);
    }
    let request = Request {
        image: &image,
        debug: args.debug(),
        name,
        limit: args.limit()?,
    };
    let found = about::compute(session, &request)?;
    crate::out::notes(&found.notes);
    crate::out::answer(args, found, text)
}

fn text(found: &Response) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "{}", found.name);
    if let Some(a) = &found.absent {
        absent(&mut out, a, found);
    }
    if let Some(s) = &found.symbol {
        present(&mut out, s, found);
    }
    out
}

/// How its class declares it.
fn declared(found: &Response) -> String {
    match found.declared.as_deref() {
        None | Some([]) => "declared".into(),
        Some(words) => words.join("; "),
    }
}

fn absent(out: &mut String, a: &Absent, found: &Response) {
    let head = match a.why {
        Why::Ambiguous => "Not one symbol's name",
        Why::NoBytecode => "No bytecode",
        _ => "Not in the image",
    };
    let _ = writeln!(out, "{head}: {}.", a.reason);
    for what in &a.not_recorded {
        let _ = writeln!(out, "Not known: {what}.");
    }
    if let Some(class) = &found.member_of {
        let how = match a.why {
            Why::NoBytecode => String::new(),
            _ => format!(": {}", declared(found)),
        };
        let _ = writeln!(out, "Declared by {class}{how}.");
    }
    if let Some(name) = &a.type_name {
        let _ = writeln!(
            out,
            "The type is {name} (hexcavator types --layout shows it)."
        );
    }
    if let Some(copies) = &a.inlined_copies {
        inlined_copies(out, copies);
    }
    if !a.matches.is_empty() {
        let head = match a.why {
            Why::Ambiguous => "It could be",
            _ => "Names like it",
        };
        let _ = writeln!(out, "\n{head}, {}:", a.match_count);
        for m in &a.matches {
            let what = match m.what {
                What::Function => "function",
                What::Data => "data",
                What::Inlined => "inlined",
                What::Discarded => "dropped",
                What::Type => "type",
            };
            let _ = writeln!(out, "  {what:<9} {}", m.name);
        }
        crate::out::more(out, a.matches.len(), a.match_count);
    }
}

/// A function's copies inlined into others.
fn inlined_copies(out: &mut String, copies: &Copies) {
    if copies.unplaced {
        let _ = writeln!(out, "\nInlined into others, how often isn't recorded:");
        for f in &copies.functions {
            let instances = crate::lines::of_instances(f.instance_count);
            let _ = writeln!(out, "  {}{instances}", f.function);
        }
        crate::out::more(out, copies.functions.len(), copies.function_count);
        return;
    }
    let _ = writeln!(
        out,
        "\nInlined into others, {} bytes of their code:",
        num(copies.size)
    );
    let _ = writeln!(out, "{:>11} {:>9}  Function", "Bytes", "Copies");
    for f in &copies.functions {
        let _ = writeln!(
            out,
            "{:>11} {:>9}  {}",
            num(f.size),
            num(f.copy_count),
            f.function
        );
    }
    crate::out::more(out, copies.functions.len(), copies.function_count);
}

fn present(out: &mut String, s: &Present, found: &Response) {
    let _ = writeln!(
        out,
        "{} at {}: {} bytes in the file, {} in memory",
        s.kind,
        s.address,
        num(s.file),
        num(s.vm)
    );
    if let Some(into) = &s.folded_into {
        let _ = writeln!(
            out,
            "Folded into {into} (identical code folding): its bytes are that one's."
        );
    }
    let p = &s.placement;
    let part = |before: &str, what: &Option<String>, after: &str| {
        what.as_ref()
            .map(|w| format!("{before}{w}{after}"))
            .unwrap_or_default()
    };
    let _ = writeln!(
        out,
        "In {}{}{}",
        p.section.as_deref().unwrap_or("?"),
        part(", COFF group ", &p.group, ""),
        part(" (", &p.group_description, ")")
    );
    if let Some(c) = &p.compiland {
        let sure = match p.library_known {
            Some("likely") => " (likely)",
            Some("not-known") => " (its library isn't known)",
            _ => "",
        };
        let _ = writeln!(out, "From {c}{}{sure}", part(", of ", &p.library, ""));
    }
    if let Some(at) = &s.source {
        let _ = writeln!(out, "Defined at {}:{}", at.source, at.line);
    }
    if let Some(class) = &found.member_of {
        let _ = writeln!(out, "A member of {class}: {}.", declared(found));
    }
    if let Some(p) = &s.pgo {
        pgo(out, p);
    }
    if !s.namesakes.is_empty() {
        let _ = writeln!(
            out,
            "\nOthers of its name, {} (each by its address):",
            num(s.namesakes.len())
        );
        for n in &s.namesakes {
            let from = n.compiland.as_deref().unwrap_or("");
            let _ = writeln!(out, "  {} {:>11} bytes  {from}", n.address, num(n.vm));
        }
    }
    if !s.folded_names.is_empty() {
        let _ = writeln!(
            out,
            "\nFolded into it (identical code folding), {}:",
            num(s.folded_names.len())
        );
        for f in &s.folded_names {
            let _ = writeln!(out, "  {f}");
        }
    }
    if s.blocks.len() > 1 {
        let _ = writeln!(out, "\nIts code's blocks (split by PGO):");
        for b in &s.blocks {
            let _ = writeln!(
                out,
                "  {:<9} {} {:>11} bytes  {}",
                b.block,
                b.address,
                num(b.file),
                b.placement.group.as_deref().unwrap_or("")
            );
        }
    }
    inlined_into(out, s);
    if let Some(copies) = &s.inlined_copies {
        inlined_copies(out, copies);
    }
}

/// The functions inlined into one.
fn inlined_into(out: &mut String, s: &Present) {
    if s.inlined_functions.is_empty() {
        return;
    }
    if s.inlined_unplaced {
        let into = match s.inlined_instance_count {
            Some(count) => format!("one or more of its {} instances", num(count)),
            None => "it".to_string(),
        };
        let _ = writeln!(
            out,
            "\nInlined into {into}, {} functions (where, how often, and how many bytes isn't recorded):",
            num(s.inlined_functions.len())
        );
        for i in &s.inlined_functions {
            let _ = writeln!(out, "  {}", i.name);
        }
    } else {
        let total: u64 = s.inlined_functions.iter().map(|i| i.size).sum();
        let _ = writeln!(
            out,
            "\nInlined into it, {} functions, {} bytes of its code:",
            num(s.inlined_functions.len()),
            num(total)
        );
        let _ = writeln!(out, "{:>11} {:>9}  Function", "Bytes", "Copies");
        for i in &s.inlined_functions {
            let inner = if i.depth > 0 {
                "  (inside another inlined function)"
            } else {
                ""
            };
            let _ = writeln!(
                out,
                "{:>11} {:>9}  {}{inner}",
                num(i.size),
                num(i.copy_count),
                i.name
            );
        }
    }
}

fn pgo(out: &mut String, p: &Pgo) {
    let speed = if p.optimized_for_speed {
        "speed"
    } else {
        "size"
    };
    let counts = match (p.invocations, p.dynamic_instructions) {
        (Some(i), Some(d)) => format!(
            "called {} times in training, {} instructions run",
            num(i),
            num(d)
        ),
        _ => "never run in training".into(),
    };
    if p.optimized {
        let _ = writeln!(out, "Optimized by PGO, for {speed}: {counts}.");
    } else if p.counts_valid {
        // (No S_POGODATA: what training counted isn't recorded.)
        let counts = if p.invocations.is_none() {
            "its counts not recorded".into()
        } else {
            counts
        };
        let _ = writeln!(
            out,
            "Seen by PGO's training ({counts}), but not optimized with its profile; compiled for {speed}."
        );
    } else {
        let _ = writeln!(out, "Compiled for {speed}, without PGO.");
    }
}

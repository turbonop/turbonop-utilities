//! `hexcavator about`: everything known about one function or datum of an
//! image. Where it is (section, COFF group, compiland, library, source
//! line), its size, the names identical code folding merged with it, the
//! functions inlined into it, what its class says of it (virtual, pure,
//! static), and what PGO's training counted of it; or, if it isn't in the
//! image, why: inlined wherever it is called, or never kept.

mod difference;

use crate::options::{self, Arguments, OptionSpec, Outcome};
use std::fmt::Write as _;

use turbonop_explore::Session;
use turbonop_explore::about::{self, Absent, Pgo, Present, Request, Response};

pub(crate) const ABOUT: &str = "\
Everything known about one function or datum (by its name as the symbols
give it, or without its parameters if just one has that), from the image
and its debug information (a PDB, or DWARF):

- where it is: its section and COFF group (and what each holds), its
  compiland and library, and the source line it is defined at;
- its size, and its code's blocks (a function PGO split);
- the names identical code folding merged with it, or the one it was
  merged into;
- the functions inlined into it, by the bytes their copies take;
- what its class says of it: virtual (introduced or overriding), pure,
  static;
- what PGO's training counted of it (a PDB's: whether PGO optimized it,
  for speed or size, and how often it ran).

A function or datum the image doesn't have is explained: inlined
wherever it is called (its copies, and where), or declared but never
kept (nothing referred to it, and the linker removed it: /OPT:REF,
--gc-sections, -dead_strip; or no code of it was ever compiled in).

With a base: it before and after: its size, address, section, group,
compiland, library, and source line, each if it isn't what it was; its
code's lines that differ, addresses left out (else what it refers to that
has another name); or a datum's bytes and pointers that differ.";

pub(crate) const OPTIONS: &[OptionSpec] = &[options::DEBUG, options::BASE_DEBUG, options::JSON];

pub(crate) fn run(args: &Arguments, slice: turbonop_macho::SliceChoice) -> Outcome {
    let (image, name) = args.image_with("name")?;
    if let Some(base) = args.one_base()? {
        return difference::run(args, &image, name, &base, slice);
    }
    let request = Request {
        image: &image,
        debug: args.debug(),
        name,
    };
    let found = about::compute(&Session::new(slice), &request)?;
    crate::out::answer(args, found, text)
}

fn text(found: &Response) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "{}", found.name);
    if let Some(note) = &found.note {
        let _ = writeln!(out, "({note})");
    }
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
    let _ = writeln!(out, "Not in the image: {}.", a.reason);
    if let Some(i) = a.inlined_copies.as_ref().filter(|i| !i.into.is_empty()) {
        let _ = writeln!(out, "Inlined into: {}", i.into.join("; "));
    }
    if let Some(class) = &found.member_of {
        let _ = writeln!(out, "Declared by {class}: {}.", declared(found));
    }
    if !a.similar.is_empty() {
        let more = a.similar_count.saturating_sub(a.similar.len());
        let more = if more > 0 {
            format!("; and {more} more (hexcavator symbols finds them, by name)")
        } else {
            String::new()
        };
        let _ = writeln!(out, "Names like it: {}{more}", a.similar.join("; "));
    }
}

fn present(out: &mut String, s: &Present, found: &Response) {
    let _ = writeln!(
        out,
        "{} at {}: {} bytes in the file, {} in memory",
        s.kind, s.address, s.file, s.vm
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
        let _ = writeln!(out, "From {c}{}", part(", of ", &p.library, ""));
    }
    if let Some(at) = &s.source {
        let _ = writeln!(out, "Defined at {}:{}", at.file, at.line);
    }
    if let Some(class) = &found.member_of {
        let _ = writeln!(out, "A member of {class}: {}.", declared(found));
    }
    if let Some(p) = &s.pgo {
        pgo(out, p);
    }
    if !s.folded.is_empty() {
        let _ = writeln!(
            out,
            "\nFolded into it (identical code folding), {}:",
            s.folded.len()
        );
        for f in &s.folded {
            let _ = writeln!(out, "  {f}");
        }
    }
    if s.blocks.len() > 1 {
        let _ = writeln!(out, "\nIts code's blocks (split by PGO):");
        for b in &s.blocks {
            let _ = writeln!(
                out,
                "  {:<9} {} {:>8} bytes  {}",
                b.block,
                b.address,
                b.file,
                b.placement.group.as_deref().unwrap_or("")
            );
        }
    }
    if !s.inlined.is_empty() {
        let total: u64 = s.inlined.iter().map(|i| i.size).sum();
        let _ = writeln!(
            out,
            "\nInlined into it, {} functions, {total} bytes of its code:",
            s.inlined.len()
        );
        let _ = writeln!(out, "{:>8} {:>6}  Function", "Bytes", "Copies");
        for i in &s.inlined {
            let inner = if i.depth > 0 {
                "  (inside another inlined function)"
            } else {
                ""
            };
            let _ = writeln!(out, "{:>8} {:>6}  {}{inner}", i.size, i.copies, i.name);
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
        (Some(i), Some(d)) => format!("called {i} times in training, {d} instructions run"),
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

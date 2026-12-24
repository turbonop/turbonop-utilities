//! `hexcavator linkerlog`: what a link's `/VERBOSE` output says, and why each
//! library member is in the image.

use crate::options::{self, Arguments, OptionSpec, Outcome};
use crate::out::more;
use std::fmt::Write as _;
use std::path::Path;

use turbonop_explore::Session;
use turbonop_explore::linkerlog::{
    self, Changes, Members, Question, Request, Response, Step, Summary, Why,
};

pub(crate) const ABOUT: &str = "\
Reads what a linker says about a link: which library members were linked
and why, what was discarded, and what was folded. The MSVC linker's
/VERBOSE output (link ... /VERBOSE > log), or the Unix linkers': lld's
--why-extract=<file> table, --why-live=<symbol> chains, and
--print-gc-sections; ld64's (and lld's Mach-O port's) -why_load and
-why_live; GNU ld's map (-Map) and --print-gc-sections. (Several of them
in one file, a linker's output and error together, are read together.)

With a base build's log after `--`: what changed, the members linked now and
not then (with why), and those no longer linked.";

pub(crate) const OPTIONS: &[OptionSpec] = &[
    options::value(
        &["why"],
        "<member>",
        "why a member (lib(member), or just member.obj) was linked: the symbol it was loaded \
         for, and who referenced it, back to an input on the command line",
    ),
    options::value(
        &["image"],
        "<image>",
        "rank the image's library members by size (using its debug information), each with \
         why it was linked",
    ),
    options::value(
        &["debug", "pdb"],
        "<path>",
        "the image's debug information (default: found from the image)",
    ),
    options::LIMIT,
    options::JSON,
];

pub(crate) fn run(args: &Arguments, session: &Session) -> Outcome {
    let (why, image) = (args.text("why"), args.path("image"));
    let base = args.one_base()?;
    let limit = args.limit()?;
    let question = if let Some(base) = &base {
        Question::Since(base)
    } else if let Some(input) = &why {
        Question::Why(input)
    } else if let Some(image) = &image {
        Question::Members {
            image,
            debug: args.debug(),
        }
    } else {
        Question::Summary
    };
    let request = Request {
        log: Path::new(args.one("log")?),
        question,
        limit,
    };
    let found = linkerlog::compute(session, &request)?;
    crate::out::answer(args, found, |found| match found {
        Response::Summary(s) => summary(s),
        Response::Why(w) => explain(w).join("\n") + "\n",
        Response::Changes(c) => changes(c),
        Response::Members(m) => {
            let image = image.as_deref().unwrap_or(Path::new(""));
            members(m, image)
        }
    })
}

/// Why an input was linked, as lines.
fn explain(why: &Why) -> Vec<String> {
    steps(&why.input, why.linked, &why.chain)
}

fn steps(input: &str, linked: bool, why: &[Step]) -> Vec<String> {
    if why.is_empty() {
        return vec![if linked {
            format!("{input} was given on the command line (or the log doesn't say why).")
        } else {
            format!("{input} isn't in the log.")
        }];
    }
    why.iter()
        .map(|r| {
            let by = if r.referenced_in.is_empty() {
                "the linker itself (the entry point or load configuration)".to_string()
            } else {
                r.referenced_in.join(", ")
            };
            format!(
                "{} was loaded for {}, referenced in {by}",
                r.input, r.symbol
            )
        })
        .collect()
}

fn changes(c: &Changes) -> String {
    let mut out = String::new();
    let _ = writeln!(
        out,
        "Inputs linked: {} (was {}); /OPT:REF discarded {} (was {}); /OPT:ICF folded {} (was {}).",
        c.new_linked_count,
        c.old_linked_count,
        c.new_discarded_count,
        c.old_discarded_count,
        c.new_folded_count,
        c.old_folded_count
    );
    let _ = writeln!(
        out,
        "\n{} linked now and not before:",
        crate::out::counted(c.added_count, "library member", "library members")
    );
    for m in &c.added {
        let _ = writeln!(out, "  {}", m.input);
        for line in explain(m) {
            let _ = writeln!(out, "      {line}");
        }
    }
    more(&mut out, c.added.len(), c.added_count);
    let _ = writeln!(
        out,
        "\n{} no longer linked:",
        crate::out::counted(c.removed_count, "library member", "library members")
    );
    for m in &c.removed {
        let _ = writeln!(out, "  {m}");
    }
    more(&mut out, c.removed.len(), c.removed_count);
    out
}

fn summary(log: &Summary) -> String {
    let mut out = String::new();
    // (A Unix linker's log names no inputs, ICF, or COMDATs: its own terms.)
    let unix = log.linked_count == 0 && log.fold_count == 0;
    if !unix {
        let _ = writeln!(out, "{} inputs linked.", log.linked_count);
    }
    let _ = writeln!(out, "Library members loaded:");
    for l in &log.libraries {
        let _ = writeln!(out, "  {:>6}  {}", l.member_count, l.library);
    }
    more(&mut out, log.libraries.len(), log.library_count);
    if unix {
        if log.discarded_count > 0 {
            let _ = writeln!(
                out,
                "Sections removed as unused (garbage collected): {}",
                log.discarded_count
            );
            for d in &log.discarded_symbols {
                let _ = writeln!(out, "  {}:({})", d.input, d.symbol);
            }
            more(&mut out, log.discarded_symbols.len(), log.discarded_count);
        }
        if !log.live.is_empty() {
            let _ = writeln!(out, "Why symbols are live:");
            for l in &log.live {
                let _ = writeln!(out, "  {}", l.symbol);
                for step in &l.chain {
                    let _ = writeln!(out, "    referenced by {step}");
                }
            }
            more(&mut out, log.live.len(), log.live_count);
        }
        return out;
    }
    let _ = writeln!(
        out,
        "/OPT:REF discarded {} COMDATs; /OPT:ICF folded {} into {} others.",
        log.discarded_count, log.folded_count, log.fold_count
    );
    if !log.unused_libraries.is_empty() {
        let _ = writeln!(out, "Unused libraries (searched, nothing taken):");
        for l in &log.unused_libraries {
            let _ = writeln!(out, "  {l}");
        }
    }
    out
}

fn members(found: &Members, image: &Path) -> String {
    let mut out = String::new();
    let _ = writeln!(
        out,
        "The largest library members of {}, and why each was linked:",
        image.display()
    );
    for m in &found.members {
        let _ = writeln!(out, "{:>10} {:>10}  {}", m.file, m.vm, m.member);
        for line in steps(&m.member, m.linked, &m.chain) {
            let _ = writeln!(out, "                        {line}");
        }
    }
    more(&mut out, found.members.len(), found.member_count);
    out
}

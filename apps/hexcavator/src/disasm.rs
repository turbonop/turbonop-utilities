//! `hexcavator disasm`: a function's instructions, of any format; two
//! functions' compared; and where a function is defined.

use std::fmt::Write as _;

use turbonop_explore::Session;
use turbonop_explore::disasm::{
    self, Body, Code, Compared, ComparedLine, Disassembly, Found, Question, Request, Response,
    Whose,
};
use turbonop_listing::disasm::Labels;

use crate::options::{self, Arguments, OptionSpec, Outcome};

pub(crate) const ABOUT: &str = "\
A function's code (x86, x86-64, ARM32, ARM64, RISC-V, WebAssembly, .NET's
MSIL), of a PE, ELF, Mach-O, or WebAssembly image or object. Its name is as the
debug information, symbol table, or name section has it, or shorter if just
one answers to it; or an address in it (0x..., as `hexcavator at` takes it).
Labels are Bloaty's (0:, >0 ahead, <0 behind), unless by block. A WebAssembly
address is an offset into the code section, as in DWARF.";

pub(crate) const OPTIONS: &[OptionSpec] = &[
    options::DEBUG,
    options::flag(
        &["blocks"],
        "by basic block, each set apart and labeled L1, L2, ... on the line before it",
    ),
    options::value(
        &["compare"],
        "<function>",
        "its code compared with another function's, line by line, without \
         addresses: what tells two instances of a template apart, and how alike they are",
    ),
    options::flag(
        &["definition"],
        "where it is defined instead: the source file and line",
    ),
    options::flag(
        &["json"],
        "as JSON: the instructions (bytes, text, label, how control leaves each, its target), the \
         basic blocks and the edges between them, each instruction's source file and line, and the function's \
         variables",
    ),
];

pub(crate) fn run(args: &Arguments, session: &Session) -> Outcome {
    let (image, function) = args.image_with("function")?;
    let json = args.has("json");
    let question = if args.has("definition") {
        Question::Definition
    } else if let Some(other) = args.value("compare") {
        Question::Compared(other)
    } else {
        Question::Listing {
            labels: if json || args.has("blocks") {
                Labels::Blocks
            } else {
                Labels::Bloaty
            },
            sources: json,
        }
    };
    let request = Request {
        image: &image,
        debug: args.debug(),
        function,
        question,
    };
    let found = disasm::compute(session, &request)?;
    crate::out::notes(&found.notes);
    crate::out::answer(args, found, text)
}

fn text(response: &Response) -> String {
    match &response.found {
        Found::Definition(d) => format!("{}:{}\n", d.source, d.line),
        Found::Compared(c) => compared(c),
        Found::Listing(l) => listed(l),
    }
}

/// A function's listing: with the native code beside a .NET method's IL, and
/// the names of its instantiations'.
fn listed(l: &Disassembly) -> String {
    let mut out = match &l.body {
        Body::Code(c) if c.text.is_none() && c.listing.labels == Labels::Blocks => blocks(c),
        _ => l.text(),
    };
    for native in &l.native {
        let _ = write!(out, "\n{}", listed(native));
    }
    if !l.instances.is_empty() {
        let _ = writeln!(out, "\nNative code of its instantiations:");
    }
    for i in &l.instances {
        let _ = writeln!(out, "  {} bytes at {:#x}: {}", i.size, i.address.0, i.name);
    }
    out
}

/// A function by basic block.
fn blocks(code: &Code) -> String {
    let l = &code.listing;
    let mut out = String::new();
    let _ = writeln!(out, "{}:", l.name);
    for said in &code.heading {
        let _ = writeln!(out, "  // {said}");
    }
    for b in &l.blocks {
        out.push('\n');
        let lines = l.lines.iter().skip(b.first).take(b.count);
        for (i, line) in lines.enumerate() {
            if let Some(n) = line.label.filter(|_| i == 0) {
                let _ = writeln!(out, "{}:", l.label_name(n));
            }
            for il in code.il.get(b.first + i).into_iter().flatten() {
                let _ = writeln!(out, "  // {il}");
            }
            let _ = writeln!(out, " {:>16x}    {}", line.address, line.text);
        }
    }
    if let Some((at, bytes)) = &l.rest {
        let bytes: Vec<String> = bytes.iter().map(|b| format!("{b:02x}")).collect();
        let _ = writeln!(
            out,
            "\n {at:>16x}    (not instructions) {}",
            bytes.join(" ")
        );
    }
    out
}

fn compared(c: &Compared) -> String {
    let mut out = format!(
        "- {} ({} instructions)\n+ {} ({} instructions)\n{:.0}% of their lines alike\n\n",
        c.first,
        c.first_line_count,
        c.second,
        c.second_line_count,
        c.similarity * 100.0
    );
    for ComparedLine { whose, text } in &c.lines {
        let mark = match whose {
            Whose::Both => ' ',
            Whose::First => '-',
            Whose::Second => '+',
        };
        let _ = writeln!(out, "{mark} {text}");
    }
    out
}

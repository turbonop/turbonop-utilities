//! `hexcavator security`: the exploit mitigations an image was built with (PE,
//! ELF, Mach-O, WebAssembly), each on, off, not applicable, or not known,
//! with why; and, with `--audit`, the compilers and options its objects were built with, from
//! its debug information (a PDB's S_COMPILE3 and build information; DWARF
//! units' DW_AT_producer), the objects that differ from the rest, and the
//! tools that linked it.

use std::fmt::Write as _;

use turbonop_explore::Session;
use turbonop_explore::security::{self, Audit, BuildOption, Request, Response};

use crate::options::{self, Arguments, OptionSpec, Outcome};

pub(crate) const ABOUT: &str = "\
The exploit mitigations each image was built with: for PE images ASLR,
high-entropy ASLR, DEP, CFG, XFG, CET shadow stacks, EH continuation,
SafeSEH, /GS, dependent load flags, and more; for ELF, PIE, RELRO, NX, code
apart from data, stack canaries, FORTIFY_SOURCE, the C++ library's checks,
Clang's CFI, CET (IBT, SHSTK), BTI and PAC, RPATH, text relocations; for
Mach-O, PIE, NX, canaries, FORTIFY_SOURCE, ARC, pointer authentication
(arm64e), the code signature (hardened runtime, library validation,
entitlements), read-only pointers, RPATH, and encryption; for WebAssembly,
canaries, and whether a stack overflow runs into data; and in any, Rust's
overflow checks. Each is on, off, partial, or n/a, with what says so; or
unknown, if the image doesn't show it (as a stripped one may not), with why.";

pub(crate) const OPTIONS: &[OptionSpec] = &[
    options::flag(
        &["audit"],
        "also the compilers and options its objects were built with (from the PDB's records, \
         or DWARF's units), the objects built differently from the rest, and the tools that \
         linked it (a PE image's linker version and its PDB's record of the link; ELF's \
         .comment; Mach-O's LC_BUILD_VERSION; WebAssembly's producers)",
    ),
    options::value(
        &["debug", "pdb"],
        "<path>",
        "its debug information (for --audit)",
    ),
    options::JSON,
];

pub(crate) fn run(args: &Arguments, session: &Session) -> Outcome {
    crate::out::answers(
        args,
        "security",
        |image| {
            let request = Request {
                image,
                debug: args.debug(),
                audit: args.has("audit"),
            };
            security::compute(session, &request)
        },
        |_| true,
        shown,
    )
}

fn shown(found: &Response) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "{}:", found.path);
    let w = found
        .checks
        .iter()
        .map(|c| c.name.len())
        .max()
        .unwrap_or(10);
    for c in &found.checks {
        let _ = writeln!(out, "  {:<w$}  {:<7}  {}", c.name, c.state.word(), c.detail);
    }
    if let Some(why) = &found.audit_error {
        let _ = writeln!(out, "\n  build options: {why}");
    }
    if let Some(audit) = &found.audit {
        if found.audit_error.is_none() {
            builds(audit, &mut out);
        }
        if !audit.linker_options.is_empty() {
            let _ = writeln!(out, "\n  linked by:");
            let w = audit
                .linker_options
                .iter()
                .map(|(k, _)| k.len())
                .max()
                .unwrap_or(0);
            for (k, x) in &audit.linker_options {
                let _ = writeln!(out, "    {k:<w$}  {x}");
            }
        }
    }
    out.push('\n');
    out
}

/// The options objects were built with, those that differ first.
fn builds(audit: &Audit, out: &mut String) {
    let _ = writeln!(
        out,
        "\n  {} with build records",
        crate::out::counted(audit.object_count, "object", "objects")
    );
    let tools = audit.builds.iter().filter(|b| !b.compiled).count();
    if tools > 0 {
        let _ = writeln!(
            out,
            "  ({tools} of them the linker's or an assembler's, without compiler options)"
        );
    }
    // (Those of one severity are by name already.)
    let mut options: Vec<&BuildOption> = audit.compiler_options.iter().collect();
    options.sort_by_key(|o| o.severity);
    let (uniform, differing): (Vec<&BuildOption>, Vec<&BuildOption>) = options
        .into_iter()
        .partition(|o| o.values.len() == 1 && o.unrecorded_count == 0);
    for o in differing {
        let _ = writeln!(out, "\n  {} ({}):", o.option, o.severity.name());
        for v in &o.values {
            let _ = writeln!(
                out,
                "    {:<40} {:>6} {}{}",
                v.value,
                v.objects.len(),
                if v.objects.len() == 1 {
                    "object"
                } else {
                    "objects"
                },
                sample(&v.objects)
            );
        }
        if o.unrecorded_count > 0 {
            let _ = writeln!(
                out,
                "    {:<40} {:>6} {} (not recorded)",
                "-",
                o.unrecorded_count,
                if o.unrecorded_count == 1 {
                    "object"
                } else {
                    "objects"
                }
            );
        }
    }
    if !uniform.is_empty() {
        let _ = writeln!(out, "\n  the same in every object:");
        for o in uniform {
            for v in &o.values {
                let _ = writeln!(out, "    {}: {}", o.option, v.value);
            }
        }
    }
}

/// The objects' names, if they are few: a rarer value's.
fn sample(objects: &[String]) -> String {
    if objects.len() > 3 {
        return String::new();
    }
    let names: Vec<&str> = objects
        .iter()
        .map(|o| o.rsplit(['/', '\\']).next().unwrap_or(o))
        .collect();
    format!(": {}", names.join(", "))
}

//! `hexcavator recommend`: changes to a build that would make an image smaller,
//! each with the bytes it would save.

use std::fmt::Write as _;
use std::path::{Path, PathBuf};

use turbonop_explore::Session;
use turbonop_explore::recommend::{self, Request, Response};
use turbonop_program_model::toolchain::Toolchain;

use crate::options::{self, Arguments, OptionSpec, Outcome};
use crate::out::num;

pub(crate) const ABOUT: &str = "\
Changes to the build that would make an image smaller (PE, ELF, Mach-O, or
WebAssembly), largest saving first, each measured from the image and its
debug information (what can't be measured isn't recommended), in the terms
of its toolchain (MSVC's; GCC's and Clang's, MinGW's too; Apple's; or
wasm-ld's and Binaryen's; a Rust program's in Cargo's and rustc's):

- compile an object with /Gy or /Gw (-ffunction-sections or
  -fdata-sections), when it has functions or data nothing reaches that the
  linker kept with the sections they share;
- link with /OPT:REF or /OPT:ICF (--gc-sections or -dead_strip, --icf;
  for WebAssembly, wasm-opt), when the link didn't, by the unreferenced
  functions and data and the identical functions there are (the link's
  options come from the PDB's record of its command line; elsewhere, the
  image is the evidence);
- define a variable once, when copies of it are in several objects;
- hide exports (ELF shared objects, Mach-O images, PE DLLs, WebAssembly
  modules): template instantiations and inline functions
  (-fvisibility=hidden); a library's
  calls to its own exports through the PLT (-Bsymbolic-functions); and,
  given its importers, what none of them imports (-fvisibility=hidden, a
  version script; a DLL's __declspec(dllexport) or .def file), or a Mach-O
  executable's exports, which only plugins could use. A WebAssembly
  module's exports may be its host's to use, which no file shows; with
  those its importers don't import are the functions kept for them alone.

Of a Rust program, first the settings of the Cargo profile it was built
with, as far as the image shows them (each with what shows it): opt-level,
debug, strip, overflow-checks, lto, panic, incremental, codegen-units.

Of a .NET assembly, the methods, types, and field data that nothing is seen to
use: what trimming (PublishTrimmed) would take away. What a library's users can
name of it is used; or, given them (--importers), only what they do name. What
finds members by their names, as a program runs (reflection), isn't always seen.

Without debug information (none given, and none found), only what the
image's own structure and code show: its exports, relative relocations as
RELR and a .hash beside .gnu.hash (ELF), or custom sections (WebAssembly);
identical functions that aren't folded, and nearly identical ones; and
constants defined more than once.";

pub(crate) const OPTIONS: &[OptionSpec] = &[
    options::DEBUG,
    options::value(
        &["importers"],
        "<path>",
        "an executable or library that loads it, or a directory of them (searched, with its subdirectories, for those that do): what they import of its exports is kept (more than once for more)",
    )
    .repeated(),
    options::value(
        &["limit", "n"],
        "<n>",
        "how many examples of each to give (default 5; 0: all)",
    ),
    options::JSON,
];

/// The most examples given of a recommendation, unless told.
const DEFAULT_EXAMPLES: usize = 5;

pub(crate) fn run(args: &Arguments, session: &Session) -> Outcome {
    let importers: Vec<PathBuf> = args.values("importers").map(PathBuf::from).collect();
    let limit = match args.has("limit") {
        true => args.limit()?,
        false => DEFAULT_EXAMPLES,
    };
    let request = Request {
        image: Path::new(args.one("image")?),
        debug: args.debug(),
        importers: &importers,
        limit,
    };
    let found = recommend::compute(session, &request)?;
    if found.importers_cut {
        let cut =
            "not every file was searched for importers: too many, or too deep in their directories";
        crate::out::notes(&[cut.to_string()]);
    }
    crate::out::notes(&found.notes);
    crate::out::answer(args, found, shown)
}

fn shown(r: &Response) -> String {
    let mut out = String::new();
    if let Some(p) = &r.cargo_profile {
        out.push_str("A Rust program. Its Cargo profile, as far as the image shows it:\n");
        for s in &p.settings {
            let setting = format!("{}: {}", s.setting, s.value);
            let _ = writeln!(out, "  {setting:<34}  {}", s.evidence);
        }
        if !p.not_shown.is_empty() {
            let _ = writeln!(out, "  (not shown: {})", p.not_shown.join(", "));
        }
    }
    match (r.link, r.judged) {
        // (In no linker's terms.)
        (_, Some(judged)) if r.cargo_profile.is_some() => {
            let did = |b: bool| if b { "did" } else { "didn't" };
            // (An image shows no more of folding than what was left of it.)
            if r.link.is_some() || judged.opt_icf {
                let _ = writeln!(
                    out,
                    "The link {} drop functions nothing reaches, and {} fold identical ones.",
                    did(judged.opt_ref),
                    did(judged.opt_icf)
                );
            } else {
                let _ = writeln!(
                    out,
                    "The link {} drop functions nothing reaches, as the image shows it.",
                    did(judged.opt_ref)
                );
            }
        }
        (Some(l), _) => {
            let on = |b: bool| if b { "on" } else { "off" };
            let _ = writeln!(
                out,
                "The link: /OPT:REF {}, /OPT:ICF {}.",
                on(l.opt_ref),
                on(l.opt_icf)
            );
        }
        (None, Some(judged)) => {
            let did = |b: bool| if b { "did" } else { "didn't" };
            let _ = writeln!(
                out,
                "The link's options aren't recorded: as the image shows it, the link {} collect unreferenced functions ({}) and {} fold identical ones (ICF).",
                did(judged.opt_ref),
                r.toolchain.gc_option().trim_start_matches("-Wl,"),
                did(judged.opt_icf)
            );
            if r.toolchain == Toolchain::AppleLd {
                out.push_str(
                    "(Apple's ld linked it: it folds identical functions unless given -no_deduplicate, which clang gives it when it links at -O0 or -O1.)\n",
                );
            }
        }
        (None, None) if r.unreachable_unknown.is_some() => {}
        (None, None) if r.unsectioned => out.push_str(
            "The link's options aren't recorded, and its objects were compiled without -ffunction-sections, so the image can't show whether the link collected unreferenced functions (--gc-sections) or folded identical ones (ICF): neither could have.\n",
        ),
        (None, None) if r.has_debug => {}
        (None, None) => out.push_str(
            "No debug information: only what the image's structure and code show (give it with --debug for the rest).\n",
        ),
    }
    if let Some(why) = r.unreachable_unknown {
        let _ = writeln!(
            out,
            "What is unreachable can't be known ({why}): no saving from dropping it is given."
        );
    }
    let recommendations = &r.recommendations;
    if recommendations.is_empty() {
        out.push_str("No recommendations: nothing measurable to save.\n");
        return out;
    }
    let _ = writeln!(
        out,
        "{} recommendation{}, saving {} bytes in all:",
        recommendations.len(),
        if recommendations.len() == 1 { "" } else { "s" },
        num(r.saving)
    );
    for r in recommendations {
        let _ = writeln!(out, "\n  {:>11}  {}", num(r.saving), r.advice);
        for e in &r.examples {
            let _ = writeln!(out, "  {:>11}    {}", num(e.size), e.name);
        }
        let more = r.example_count - r.examples.len();
        if more > 0 {
            let _ = writeln!(
                out,
                "  {:>11}    ({} more; --limit 0 lists all)",
                "",
                num(more)
            );
        }
    }
    out
}

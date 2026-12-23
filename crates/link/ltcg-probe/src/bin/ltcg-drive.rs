//! `ltcg-drive`: link-time code generation without a linker. It drives the
//! compiler's back end (`c2.dll`) as turbonop-link does ([`turbonop_c2`]),
//! and writes the code it generates as an ordinary COFF object, for any
//! linker to link:
//!
//! ```text
//! ltcg-drive <c2.dll> <out.obj> [-root <name>]... [-arg <switch>]... <in.obj>...
//! ```
//!
//! The roots are the IL definitions something outside the IL refers to
//! (`main` by default: the C runtime's startup code calls it); the
//! switches are the back end's (`-GA` by default: an EXE).
//!
//! For studying the back end: it takes one link's worth of `/GL` objects (no
//! libraries, no native objects), and writes its object as the back end has
//! it, with the inputs' directives.

use std::path::{Path, PathBuf};

use turbonop_c2::{Backend, Events, Lists};
use turbonop_global_alloc as _;

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if let Err(e) = run(&args) {
        eprintln!("ltcg-drive: {e}");
        std::process::exit(1);
    }
}

struct Options {
    c2: PathBuf,
    out: PathBuf,
    roots: Vec<String>,
    switches: Vec<String>,
    inputs: Vec<PathBuf>,
}

fn parse(args: &[String]) -> Result<Options, String> {
    let mut roots = Vec::new();
    let mut switches = Vec::new();
    let mut paths: Vec<PathBuf> = Vec::new();
    let mut args = args.iter();
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "-root" => roots.push(args.next().ok_or("-root needs a name")?.clone()),
            "-arg" => switches.push(args.next().ok_or("-arg needs a switch")?.clone()),
            _ => paths.push(arg.into()),
        }
    }
    let [c2, out, inputs @ ..] = &paths[..] else {
        return Err(usage());
    };
    if inputs.is_empty() {
        return Err(usage());
    }
    if roots.is_empty() {
        roots.push("main".into());
    }
    if switches.is_empty() {
        switches.push("-GA".into());
    }
    Ok(Options {
        c2: c2.clone(),
        out: out.clone(),
        roots,
        switches,
        inputs: inputs.to_vec(),
    })
}

fn usage() -> String {
    "usage: ltcg-drive <c2.dll> <out.obj> [-root <name>]... [-arg <switch>]... <in.obj>...".into()
}

fn run(args: &[String]) -> Result<(), String> {
    let options = parse(args)?;
    let failed = |e: turbonop_c2::Error| e.to_string();
    let in_file = |path: &Path, e: &dyn std::fmt::Display| format!("{}: {e}", path.display());
    let events = Events {
        message: |text| eprintln!("ltcg-drive: the back end: {}", text.trim_end()),
        fatal: || std::process::exit(1),
    };
    let mut backend = Backend::load(&options.c2, &["-msilDebug"], events).map_err(failed)?;

    // Each object, opened: its publics, and its directives (which the
    // generated object doesn't have).
    let mut lists = Lists::default();
    let mut directives: Vec<u8> = Vec::new();
    for (i, input) in options.inputs.iter().enumerate() {
        let size = std::fs::metadata(input)
            .map_err(|e| in_file(input, &e))?
            .len();
        let size = u32::try_from(size).map_err(|_| in_file(input, &"larger than 4 GB"))?;
        let object = backend.open(input, 0, size, i > 0).map_err(failed)?;
        eprintln!("ltcg-drive: {}:", input.display());
        for public in &object.publics {
            let name = String::from_utf8_lossy(&public.name);
            eprintln!("  {name} ({:?})", public.kind);
            if options.roots.iter().any(|root| *root == name) {
                lists.roots.push(public.handle);
            }
        }
        directives.push(b' ');
        directives.extend(&object.directives);
    }
    if lists.roots.is_empty() {
        return Err(format!(
            "none of the roots {:?} is an IL symbol",
            options.roots
        ));
    }

    let switches: Vec<&str> = options.switches.iter().map(String::as_str).collect();
    let mut generated = backend.generate(&switches, &lists).map_err(failed)?;
    for section in &mut generated.sections {
        if section.name == b".drectve" {
            section.contents.extend(&directives);
            section.size = u32::try_from(section.contents.len())
                .map_err(|_| "the directives are larger than 4 GB")?;
        }
    }
    let object = generated.to_coff().map_err(failed)?;
    std::fs::write(&options.out, &object).map_err(|e| in_file(&options.out, &e))?;
    eprintln!(
        "ltcg-drive: wrote {} ({} bytes)",
        options.out.display(),
        object.len()
    );
    Ok(())
}

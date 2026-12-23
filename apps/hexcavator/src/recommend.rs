//! `hexcavator recommend`: changes to a build that would make an image smaller,
//! each with the bytes it would save.

use std::fmt::Write as _;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use turbonop_image::ImageView;

use serde_json::json;
use turbonop_size::findings;
use turbonop_size::recommend::{Link, Recommendation, Toolchain, recommend};

pub const USAGE: &str = "\
usage: hexcavator recommend [options] <image>

Changes to the build that would make an image smaller (PE, ELF, Mach-O, or
WebAssembly), largest saving first, each measured from the image and its
debug information (what can't be measured isn't recommended), in the terms
of its toolchain (MSVC's; GCC's and Clang's, MinGW's too; Apple's; or
wasm-ld's and Binaryen's):

- compile an object with /Gy or /Gw (-ffunction-sections or
  -fdata-sections), when it has functions or data nothing reaches that the
  linker kept with the sections they share;
- link with /OPT:REF or /OPT:ICF (--gc-sections or -dead_strip, --icf;
  for WebAssembly, wasm-opt), when the link didn't, by the unreferenced
  functions and data and the identical functions there are (the link's
  options come from the PDB's record of its command line; elsewhere, the
  image is the evidence);
- define a variable once, when copies of it are in several objects;
- hide exports (ELF shared objects, Mach-O images, PE DLLs): template
  instantiations and inline functions (-fvisibility=hidden); a library's
  calls to its own exports through the PLT (-Bsymbolic-functions); and,
  given its importers, what none of them imports (-fvisibility=hidden, a
  version script; a DLL's __declspec(dllexport) or .def file), or a Mach-O
  executable's exports, which only plugins could use.

Without debug information (none given, and none found), only what the
image's own structure shows: its exports, relative relocations as RELR
and a .hash beside .gnu.hash (ELF), or custom sections (WebAssembly).

options:
  -debug <path> its debug information: a PDB, or a file with its DWARF
                (or -pdb; default: its own, or the one it names)
  -importers <path>
                an executable or library that loads it, or a directory of
                them (searched, with its subdirectories, for those that do):
                what they import of its exports is kept (more than once
                for more)
  -n <n>        the most examples to list of each (default 5; 0: all; as
                JSON, all unless this is given, with their count)
  -json         as JSON";

/// The most examples the text lists of a recommendation, unless told.
pub(crate) const DEFAULT_EXAMPLES: usize = 5;

pub fn run(args: &[String], slice: turbonop_macho::SliceChoice) -> ExitCode {
    let mut pdb = None;
    let mut json = false;
    let mut importers = Vec::new();
    let mut image = None;
    let mut most = None;
    let mut it = args.iter();
    while let Some(a) = it.next() {
        match a.as_str() {
            "-pdb" | "/pdb" | "-debug" | "/debug" => match it.next() {
                Some(p) => pdb = Some(PathBuf::from(p)),
                None => return usage("-pdb needs a path"),
            },
            "-json" | "/json" => json = true,
            "-n" | "/n" => match it.next().map(|n| n.parse::<usize>()) {
                Some(Ok(n)) => most = Some(if n == 0 { usize::MAX } else { n }),
                _ => return usage("-n needs a number (0: all)"),
            },
            "-importers" | "/importers" => match it.next() {
                Some(p) => importers.push(PathBuf::from(p)),
                None => return usage("-importers needs a path"),
            },
            a if image.is_none() => image = Some(PathBuf::from(a)),
            a => return usage(&format!("unexpected argument '{a}'")),
        }
    }
    let Some(image) = image else {
        return usage("no image given");
    };
    let written = |r: &Recommended| {
        if json {
            as_json(r, most.unwrap_or(usize::MAX))
        } else {
            as_text(r, most.unwrap_or(DEFAULT_EXAMPLES))
        }
    };
    match report(&image, pdb.as_deref(), &written, &importers, slice) {
        Ok(text) => crate::out::print(text.as_bytes()),
        Err(e) => {
            ereport!("hexcavator recommend: {e}");
            ExitCode::FAILURE
        }
    }
}

fn usage(message: &str) -> ExitCode {
    crate::commands::misused("recommend", message);
    ExitCode::from(2)
}

fn report(
    path: &Path,
    pdb: Option<&Path>,
    written: &dyn Fn(&Recommended) -> String,
    importers: &[PathBuf],
    slice: turbonop_macho::SliceChoice,
) -> Result<String, String> {
    let show = |p: &Path| p.display().to_string();
    let opened = match turbonop_program::Opened::open_with(path, pdb, slice) {
        Ok(o) => o,
        // No debug information to be found: what the image's structure
        // shows, which needs none.
        Err(turbonop_program::Error::NoDebug { .. }) if pdb.is_none() => {
            let map =
                turbonop_mmap::Mmap::open(path).map_err(|e| format!("{}: {e}", show(path)))?;
            let image = turbonop_image::AnyImage::parse_with(&map, slice)
                .map_err(|e| format!("{}: {e}", show(path)))?;
            let mut r = structural_only(&image);
            with_exports(&mut r, &image, path, importers);
            with_libraries(&mut r, &image, path, slice);
            return Ok(written(&r));
        }
        Err(e) => return Err(e.to_string()),
    };
    let program = opened.program()?;
    let (image, debug) = (&program.image, &program.debug);
    let model = program.model()?;
    let syms = program.symbols()?;
    let x = program.references()?;
    let mut r = recommendations(image, debug, model, x, syms, slice);
    with_exports(&mut r, image, path, importers);
    with_libraries(&mut r, image, path, slice);
    let out = written(&r);
    // (Freeing a big program's analyses takes seconds: left to the exit.)
    crate::out::dispose(program);
    crate::out::dispose(opened);
    Ok(out)
}

/// Adds the libraries the image at `path` is linked with that nothing of
/// it uses ([`turbonop_size::recommend::unused_libraries`]), as its
/// loader finds them ([`turbonop_deps`]): an ELF image's `DT_NEEDED`
/// libraries, found, that define none of its undefined symbols; a Mach-O
/// image's dylibs (not re-exported or upward ones) none of its binds name,
/// unless it binds any by flat namespace (which any library could
/// satisfy). Largest saving first with the rest.
pub(crate) fn with_libraries(
    r: &mut Recommended,
    image: &turbonop_image::AnyImage<'_>,
    path: &Path,
    slice: turbonop_macho::SliceChoice,
) {
    use turbonop_deps::DepKind;
    if r.toolchain.as_needed_option().is_none()
        || (image.elf().is_none() && image.macho().is_none())
    {
        return;
    }
    let options = turbonop_deps::Options {
        max_modules: 256,
        slice,
        ..turbonop_deps::Options::default()
    };
    let Ok(graph) = turbonop_deps::analyze(path, &options) else {
        return;
    };
    let Some(root) = graph.modules.first() else {
        return;
    };
    let mut unused: Vec<(String, u64)> = Vec::new();
    if let Some(elf) = image.elf() {
        // (Each `DT_NEEDED` entry, and its name in `.dynstr`.)
        let entry = if elf.class() == turbonop_elf::Class::Elf64 {
            16
        } else {
            8
        };
        for d in &root.deps {
            let found = graph
                .modules
                .get(d.module)
                .is_some_and(|m| m.status.path().is_some());
            if d.kind == DepKind::Needed && found && d.imports.is_empty() {
                unused.push((d.name.clone(), entry + d.name.len() as u64 + 1));
            }
        }
    } else if image.macho().is_some() && root.unresolved.is_empty() {
        let dylibs = image
            .macho_image()
            .map(turbonop_macho_image::ImageFile::dylibs)
            .unwrap_or_default();
        for d in &root.deps {
            let kind = matches!(
                d.kind,
                DepKind::Dylib | DepKind::WeakDylib | DepKind::LazyDylib
            );
            if kind && d.imports.is_empty() {
                let size = dylibs
                    .iter()
                    .find(|l| l.name == d.name.as_bytes())
                    .map_or(0, |l| u64::from(l.size));
                unused.push((d.name.clone(), size));
            }
        }
    }
    if let Some(rec) = turbonop_size::recommend::unused_libraries(r.toolchain, &unused) {
        r.recs.push(rec);
        r.recs.sort_by_key(|r| std::cmp::Reverse(r.saving));
    }
}

/// Adds what an image's exports recommend ([`turbonop_size::exports`]),
/// judged by what `importers` (files, or directories of them) import of
/// it, if any are given; largest saving first with the rest.
pub(crate) fn with_exports(
    r: &mut Recommended,
    image: &turbonop_image::AnyImage<'_>,
    path: &Path,
    importers: &[PathBuf],
) {
    use turbonop_size::exports;
    let Some(ex) = exports::exports(image) else {
        return;
    };
    let file_name = path.file_name().map(|n| n.as_encoded_bytes().to_vec());
    let name = ex.name.map(<[u8]>::to_vec).or(file_name);
    let imports = (!importers.is_empty()).then(|| scan_importers(importers, name.as_deref()));
    let c_prefix = image.symbol_prefix();
    // (By whichever scheme mangled it; a Mach-O C name without its `_`.)
    let demangle = |n: &[u8]| -> String {
        turbonop_demangle::Demangler::new().source_name(
            &String::from_utf8_lossy(n),
            turbonop_demangle::msvc::flags::NO_PTR64,
            c_prefix,
        )
    };
    r.recs
        .extend(exports::recommend(&ex, imports.as_ref(), &demangle));
    r.recs.sort_by_key(|r| std::cmp::Reverse(r.saving));
    r.importers = imports.map(|i| i.importers);
}

/// What the importers given (files, or directories searched with their
/// subdirectories) import of the image named `name`, read in parallel.
fn scan_importers(paths: &[PathBuf], name: Option<&[u8]>) -> turbonop_size::exports::Imports {
    let mut files = Vec::new();
    for p in paths {
        gather(p, 0, &mut files);
    }
    if files.len() >= MAX_IMPORTERS {
        ereport!(
            "hexcavator recommend: only the first {MAX_IMPORTERS} files were searched for importers"
        );
    }
    let threads = std::thread::available_parallelism()
        .map_or(1, std::num::NonZero::get)
        .min(files.len().max(1));
    let chunk = files.len().div_ceil(threads).max(1);
    let found: Vec<Vec<Vec<u8>>> = std::thread::scope(|scope| {
        let handles: Vec<_> = files
            .chunks(chunk)
            .map(|part| {
                scope.spawn(move || {
                    part.iter()
                        .filter_map(|p| {
                            let map = turbonop_mmap::Mmap::open(p).ok()?;
                            turbonop_size::exports::imports_of(&map, name)
                        })
                        .collect::<Vec<_>>()
                })
            })
            .collect();
        handles
            .into_iter()
            .flat_map(|h| h.join().unwrap_or_default())
            .collect()
    });
    turbonop_size::exports::Imports {
        importers: found.len(),
        names: found.into_iter().flatten().collect(),
    }
}

/// The most files searched for importers.
const MAX_IMPORTERS: usize = 1 << 20;

/// The files at `path`: it, or those in it and its subdirectories.
fn gather(path: &Path, depth: u32, out: &mut Vec<PathBuf>) {
    if out.len() >= MAX_IMPORTERS {
        return;
    }
    match std::fs::metadata(path) {
        Ok(m) if m.is_dir() && depth < 8 => {
            let Ok(dir) = std::fs::read_dir(path) else {
                return;
            };
            let mut entries: Vec<PathBuf> = dir.filter_map(Result::ok).map(|e| e.path()).collect();
            entries.sort();
            for e in entries {
                gather(&e, depth + 1, out);
            }
        }
        Ok(m) if m.is_file() => out.push(path.to_path_buf()),
        _ => {}
    }
}

/// The recommendations for a program, with what they were judged by.
pub(crate) struct Recommended {
    pub recs: Vec<Recommendation>,
    pub toolchain: Toolchain,
    /// The link's options, if its debug information records them.
    pub link: Option<Link>,
    /// What the link did: its options, or else as the image shows it
    /// ([`Link::evidence`]); `None` without debug information, or when the
    /// image can't show it (see `unsectioned`).
    pub judged: Option<Link>,
    /// Whether every object whose options are recorded was compiled without
    /// -ffunction-sections (on ELF): the link could neither collect nor
    /// fold functions, whatever its options.
    pub unsectioned: bool,
    /// Whether there was debug information (else only what the image's
    /// structure shows).
    pub debug: bool,
    /// How many importers of the image were read (`-importers`), if any
    /// were given.
    pub importers: Option<usize>,
    /// What exception handling costs, by function (with debug
    /// information): their unwind information and handlers' data in all,
    /// and each function's, most costly first: (name, unwind, handlers, whether its
    /// cleanups are needless).
    pub exceptions: Option<ExceptionSummary>,
}

/// What exception handling costs an image (see `Recommended::exceptions`).
pub(crate) struct ExceptionSummary {
    pub unwind: u64,
    pub handlers: u64,
    pub functions: Vec<(String, u64, u64, bool)>,
}

/// What an image's strings recommend (`turbonop_size::recommend::strings`),
/// a string in `symbols` (data, by start) being in named data unless the
/// symbol is a string literal's (a PDB's `` `string' ``).
fn string_recommendations(
    image: &turbonop_image::AnyImage<'_>,
    toolchain: Toolchain,
    symbols: &[(u64, u64, String)],
    rust: bool,
) -> Vec<Recommendation> {
    let named = |at: u64| {
        turbonop_size::relocations::containing(symbols, at).is_some_and(|i| {
            let n = symbols[i].2.as_str();
            n != "`string'" && !n.starts_with(".L") && n != "(anonymous)"
        })
    };
    turbonop_size::recommend::strings(image, toolchain, &named, rust)
}

/// The recommendations for an image without debug information: what its
/// structure shows ([`turbonop_size::recommend::structural`]).
pub(crate) fn structural_only(image: &turbonop_image::AnyImage<'_>) -> Recommended {
    let mut recs = turbonop_size::recommend::structural(image);
    let toolchain = Toolchain::of(image, None);
    let own =
        crate::relocations::demangled(turbonop_size::relocations::image_symbols(image), image);
    recs.extend(string_recommendations(image, toolchain, &own, false));
    recs.sort_by_key(|r| std::cmp::Reverse(r.saving));
    Recommended {
        recs,
        toolchain,
        link: None,
        judged: None,
        unsectioned: false,
        debug: false,
        importers: None,
        exceptions: None,
    }
}

pub(crate) fn recommendations(
    image: &turbonop_image::AnyImage<'_>,
    debug: &turbonop_debuginfo::DebugInfo<'_>,
    model: &turbonop_size::Model,
    x: &turbonop_size::xref::Xref,
    syms: &[turbonop_size::symbols::Symbol],
    slice: turbonop_macho::SliceChoice,
) -> Recommended {
    let toolchain = Toolchain::of(image, Some(debug));
    // (A Rust program's advice is in Rust's terms.)
    let rust = turbonop_size::recommend::is_rust(syms);
    let link = debug
        .linker_info()
        .ok()
        .and_then(|i| i.command_line().map(Link::from_command_line));
    let compiled = turbonop_size::compiled::Compiled::of(debug);
    // (Objects compiled without -ffunction-sections leave nothing to judge
    // an ELF link's options by.)
    let unsectioned = link.is_none() && image.elf().is_some() && compiled.no_function_sections();
    let mut judged = link.unwrap_or_else(|| Link::evidence(image, debug, &compiled));
    // wasm-ld collects unreferenced functions and data unless given
    // --no-gc-sections: a module that keeps none it could have dropped was
    // linked so.
    if link.is_none() && image.wasm().is_some() {
        judged.opt_ref = !x.ids().any(|n| {
            !x.reach.is_reached(n)
                && x.kinds[n as usize].is_some()
                && matches!(x.kept(n), turbonop_size::xref::Kept::Comdat)
        });
    }
    use turbonop_par::join;
    // The analyses below are independent: each runs on its own thread
    // (and most across cores themselves). Their advice is gathered in
    // the same order as ever.
    let fingerprints = || {
        let folds = turbonop_size::fingerprint::foldable(image, model, x);
        // Templates' instantiations alike but for constants, sizes, callees.
        let near = turbonop_size::fingerprint::near_identical(image, model, x, &folds);
        (folds.classes, near)
    };
    // Functions inlined where calls would cost less.
    let inlined = || -> Option<Recommendation> {
        let defined = || -> rustc_hash::FxHashSet<&str> {
            syms.iter()
                .filter(|s| matches!(s.kind, turbonop_size::symbols::SymbolKind::Function))
                .map(|s| findings::strip_parameters(&s.name))
                .collect()
        };
        let (defined, sites) = join(defined, || debug.inline_sites());
        let sites = sites.ok()?;
        let weighed = turbonop_size::inlining::weigh(sites, image.arch(), &|n| defined.contains(n));
        turbonop_size::recommend::inlining(&weighed, toolchain, image.arch(), rust)
    };
    let pointers_and_strings = || {
        // Pointer-heavy data, whose pointers each cost a relocation.
        let mut data: Vec<(u64, u64, String)> = syms
            .iter()
            .filter(|s| {
                s.size.vm > 0 && !matches!(s.kind, turbonop_size::symbols::SymbolKind::Function)
            })
            .map(|s| (s.addr, s.addr.saturating_add(s.size.vm), s.name.clone()))
            .collect();
        data.sort_by_key(|s| s.0);
        // (The image's own symbols where the debug information has none.)
        let data = turbonop_size::relocations::merge_symbols(
            turbonop_size::relocations::merge_symbols(
                data,
                crate::relocations::debug_file_symbols(debug, slice),
            ),
            crate::relocations::demangled(turbonop_size::relocations::image_symbols(image), image),
        );
        let relocs = turbonop_size::relocations::relocations(image);
        let pointers = turbonop_size::recommend::pointer_tables(&relocs, &data, toolchain);
        // The build's paths, and string literals with copies.
        let strings = string_recommendations(image, toolchain, &data, rust);
        (pointers, strings)
    };
    // Exception handling: cleanups nothing can throw through.
    let exceptions = || turbonop_size::exceptions::exceptions(image, x, syms);
    let (((classes, near), duplicates), ((inlined, (pointers, strings)), eh)) = join(
        || {
            join(fingerprints, || {
                findings::duplicate_data(image, debug, syms)
            })
        },
        || join(|| join(inlined, pointers_and_strings), exceptions),
    );
    // Identical functions matter only if the link didn't fold them.
    let foldable = (!judged.opt_icf).then_some(&classes[..]);
    let mut recs = recommend(x, toolchain, Some(judged), foldable, &duplicates, &compiled);
    recs.extend(inlined);
    recs.extend(pointers);
    recs.extend(strings);
    recs.extend(turbonop_size::recommend::noexcept(x, &eh, toolchain, rust));
    // A Rust program's panics and Debug formatting.
    // (A Rust program's: its PDB's publics name its Debug implementations.)
    let debug_impls = if rust {
        turbonop_size::recommend::debug_impls(debug)
    } else {
        turbonop_hash::Set::default()
    };
    recs.extend(turbonop_size::recommend::rust(syms, &eh, &debug_impls));
    let needless: rustc_hash::FxHashSet<usize> = eh.needless.iter().copied().collect();
    let (unwind, handlers) = eh.totals();
    let exceptions = (unwind + handlers > 0).then(|| ExceptionSummary {
        unwind,
        handlers,
        functions: eh
            .functions
            .iter()
            .enumerate()
            .map(|(i, f)| {
                (
                    x.names[f.node as usize].clone(),
                    f.unwind,
                    f.handlers,
                    needless.contains(&i),
                )
            })
            .collect(),
    });
    recs.extend(turbonop_size::recommend::near_identical(&near, rust));
    // And what the image's structure says, largest saving first with the
    // rest.
    recs.extend(turbonop_size::recommend::structural(image));
    recs.sort_by_key(|r| std::cmp::Reverse(r.saving));
    Recommended {
        recs,
        toolchain,
        link,
        judged: (!unsectioned).then_some(judged),
        unsectioned,
        debug: true,
        importers: None,
        exceptions,
    }
}

fn toolchain_name(t: Toolchain) -> &'static str {
    t.name()
}

/// As text, with the largest `most` examples of each.
pub(crate) fn as_text(r: &Recommended, most: usize) -> String {
    let recs = &r.recs;
    let mut out = String::new();
    match (r.link, r.judged) {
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
        (None, None) if r.unsectioned => out.push_str(
            "The link's options aren't recorded, and its objects were compiled without -ffunction-sections, so the image can't show whether the link collected unreferenced functions (--gc-sections) or folded identical ones (ICF): neither could have.\n",
        ),
        (None, None) if r.debug => {}
        (None, None) => out.push_str(
            "No debug information: only what the image's structure shows (give it with -debug for the rest).\n",
        ),
    }
    if recs.is_empty() {
        out.push_str("No recommendations: nothing measurable to save.\n");
        return out;
    }
    let total: u64 = recs.iter().map(|r| r.saving).sum();
    let _ = writeln!(
        out,
        "{} recommendation{}, saving {total} bytes in all:",
        recs.len(),
        if recs.len() == 1 { "" } else { "s" }
    );
    for r in recs {
        let _ = writeln!(out, "\n  {:>10}  {}", r.saving, r.advice);
        for (name, size) in r.examples.iter().take(most) {
            let _ = writeln!(out, "  {size:>10}    {name}");
        }
        if r.examples.len() > most {
            let more = r.examples.len() - most;
            let _ = writeln!(out, "  {:>10}    ({more} more; -n 0 lists all)", "");
        }
    }
    out
}

/// As JSON, with the largest `most` examples of each, and the `most` most
/// costly functions' exception handling; and how many of each there are.
pub(crate) fn as_json(r: &Recommended, most: usize) -> String {
    let (recs, link) = (&r.recs, r.link);
    let list: Vec<serde_json::Value> = recs
        .iter()
        .map(|r| {
            json!({
                "kind": r.kind,
                "advice": r.advice,
                "saving": r.saving,
                "exampleCount": r.examples.len(),
                "examples": r.examples.iter().take(most).map(|(n, s)| json!({"name": n, "size": s})).collect::<Vec<_>>(),
            })
        })
        .collect();
    let mut s = serde_json::to_string_pretty(&json!({
        "toolchain": toolchain_name(r.toolchain),
        "link": link.map(|l| json!({"optRef": l.opt_ref, "optIcf": l.opt_icf})),
        // (What the link did: its options, or as the image shows it.)
        // (Absent without debug information, which has only what the
        // image's structure shows.)
        "judged": r.judged.map(|l| json!({"optRef": l.opt_ref, "optIcf": l.opt_icf})),
        "debug": r.debug,
        // (How many of the importers given load it.)
        "importers": r.importers,
        // What exception handling costs, by function.
        "exceptions": r.exceptions.as_ref().map(|e| json!({
            "unwind": e.unwind,
            "handlers": e.handlers,
            "functionCount": e.functions.len(),
            "functions": e.functions.iter().take(most).map(|(name, unwind, handlers, needless)| json!({
                "name": name, "unwind": unwind, "handlers": handlers, "needless": needless,
            })).collect::<Vec<_>>(),
        })),
        "saving": recs.iter().map(|r| r.saving).sum::<u64>(),
        "recommendations": list,
    }))
    .unwrap_or_default();
    s.push('\n');
    s
}

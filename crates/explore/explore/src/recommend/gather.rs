//! A program's recommendations, gathered from every analysis that makes
//! some.

use std::path::Path;
use std::sync::Arc;

use turbonop_advice::cargo_profile::{Settings, is_rust_program};
use turbonop_advice::recommend::{Link, Recommendation, Terms, recommend};
use turbonop_advice::{findings, packaging};
use turbonop_clr::EntryPoint;
use turbonop_debuginfo::DebugInfo;
use turbonop_debuginfo::clr_backend::ClrInfo;
use turbonop_deps::DepKind;
use turbonop_image::{AnyImage, ImageView};
use turbonop_par::join;
use turbonop_program::{Program, cache};
use turbonop_program_model::toolchain::Toolchain;
use turbonop_references::trimming::{self, Roots, Users};
use turbonop_references::xref::Unknown;

use super::{ExceptionCost, Exceptions};
use crate::{Error, Session};

/// What is gathered for a [`Response`](super::Response), whose members of
/// these names say what they are. The recommendations are in no order.
#[derive(Clone)]
pub(super) struct Gathered {
    pub recommendations: Vec<Recommendation>,
    pub toolchain: Toolchain,
    pub link: Option<Link>,
    pub judged: Option<Link>,
    pub unsectioned: bool,
    /// Why what is unreachable can't be known, if it can't.
    pub unknown: Option<Unknown>,
    pub debug: bool,
    /// A Rust program's Cargo profile.
    pub profile: Option<Settings>,
    pub importers: Option<usize>,
    pub exceptions: Option<Exceptions>,
}

impl Gathered {
    /// Adds `more`, in Rust's terms if it is a Rust program.
    pub(super) fn add(&mut self, more: Vec<Recommendation>) {
        self.recommendations.extend(match &self.profile {
            Some(p) => p.in_rusts_terms(more, self.toolchain),
            None => more,
        });
    }
}

/// What an image's strings recommend (`turbonop_advice::recommend::strings`),
/// a string in `symbols` (data, by start) being in named data unless the
/// symbol is a string literal's (a PDB's `` `string' ``).
fn string_recommendations(
    image: &AnyImage<'_>,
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
    turbonop_advice::recommend::strings(image, toolchain, &named, rust)
}

/// The recommendations for an image without debug information: what its
/// structure shows ([`turbonop_advice::recommend::structural`]).
pub(super) fn structural_only(image: &AnyImage<'_>) -> Gathered {
    let mut recs = turbonop_advice::recommend::structural(image);
    let profile = Settings::of_symbols(image);
    let toolchain = Toolchain::of(image, None);
    let own =
        crate::relocations::demangled(turbonop_size::relocations::image_symbols(image), image);
    recs.extend(string_recommendations(
        image,
        toolchain,
        &own,
        profile.is_some(),
    ));
    if let Some(p) = &profile {
        recs = p.in_rusts_terms(recs, toolchain);
        recs.extend(Settings::strip(image));
    }
    Gathered {
        recommendations: recs,
        toolchain,
        link: None,
        judged: None,
        unsectioned: false,
        unknown: None,
        debug: false,
        profile,
        importers: None,
        exceptions: None,
    }
}

/// What gives the template, or generic, that a function of `debug`'s is an
/// instance of.
fn family_of(debug: &DebugInfo<'_>) -> fn(&str) -> Option<String> {
    use turbonop_program_model::templates::{dotnet_family, template_family};
    match debug.native_aot() {
        Some(_) => dotnet_family,
        None => template_family,
    }
}

/// What the code and data of `program`, which has no debug information,
/// recommend: functions of the same code that aren't folded, or nearly the
/// same, read-only data defined more than once, and cleanups nothing can
/// throw through. (Not what nothing reaches: without names, what refers to
/// it can be missed.)
pub(super) fn by_its_code(
    session: &Session,
    program: &Program<'_>,
) -> Result<Vec<Recommendation>, Error> {
    use turbonop_advice::recommend::{identical_data, near_identical, noexcept};
    let (image, debug) = (&program.image, &program.debug);
    let model = program.model()?;
    let symbols = program.symbols()?;
    session.check()?;
    let x = program.references()?;
    session.check()?;
    let toolchain = Toolchain::of(image, None);
    let rust = Settings::of_symbols(image).is_some();
    let compiled = turbonop_references::compiled::Compiled::of(debug);
    let folds = turbonop_references::fingerprint::foldable(image, model, x);
    let near =
        turbonop_references::fingerprint::near_identical(image, model, x, &folds, family_of(debug));
    session.check()?;
    let duplicates = findings::duplicate_data(image, debug, symbols);
    let evidence = Link::evidence(image, debug, &compiled);
    let foldable = (!evidence.opt_icf).then_some(&folds.classes[..]);
    // (It is taken to have collected what nothing reaches: see above.)
    let link = Link {
        opt_ref: true,
        ..evidence
    };
    let mut out = recommend(x, toolchain, Some(link), foldable, &duplicates, &compiled);
    out.extend(identical_data(image, x, &duplicates));
    let handled = turbonop_references::exceptions::exceptions(image, x, symbols);
    out.extend(noexcept(x, &handled, toolchain, rust));
    out.extend(near_identical(&near, Terms::of(debug, rust)));
    Ok(out)
}

/// The recommendations for `program`, a .NET assembly: what nothing uses of it
/// (nor `users`, if given), and its field data that is there more than once; or
/// a file of bytecode: what its packaging wastes. (No linker made it, and its
/// methods are IL: what a native link or compiler could do better says nothing
/// of it.)
pub(super) fn of_a_managed_program(
    session: &Session,
    program: &Program<'_>,
    users: Option<&Users>,
) -> Result<Gathered, Error> {
    let (image, debug) = (&program.image, &program.debug);
    let symbols = program.symbols()?;
    session.check()?;
    let recommendations = match debug.bytecode() {
        Some(_) => packaging::recommendations(&packaging::find(image.data())),
        None => {
            let duplicates = findings::duplicate_data(image, debug, symbols);
            let once = turbonop_advice::recommend::duplicate_field_data(&duplicates);
            session.check()?;
            let trimmed = debug.clr().and_then(|c| trimming(c, users));
            once.into_iter().chain(trimmed).collect()
        }
    };
    Ok(Gathered {
        recommendations,
        toolchain: Toolchain::of(image, Some(debug)),
        link: None,
        judged: None,
        unsectioned: false,
        unknown: None,
        debug: true,
        profile: None,
        importers: users.map(|u| u.count),
        exceptions: None,
    })
}

/// What nothing uses of the assembly `info` is, nor `users`.
fn trimming(info: &ClrInfo<'_>, users: Option<&Users>) -> Option<Recommendation> {
    let entry = info.image()?.entry_point();
    let roots = users.map_or(Roots::Own, Roots::Users);
    let unused = trimming::unused(info, roots)?;
    let is_program = !matches!(entry, EntryPoint::None);
    turbonop_advice::recommend::trimming(unused, is_program, users.is_some())
}

/// The recommendations for `program`, by its debug information: kept (see
/// [`cache`]), or gathered.
pub(super) fn recommendations(session: &Session, program: &Program<'_>) -> Result<Gathered, Error> {
    let gather = || gathered(session, program);
    let files = program.files();
    let kept = cache::remember(&files, session.slice(), "recommendations", gather)?;
    Ok(Arc::unwrap_or_clone(kept))
}

fn gathered(session: &Session, program: &Program<'_>) -> Result<Gathered, Error> {
    let (image, debug) = (&program.image, &program.debug);
    let model = program.model()?;
    session.check()?;
    let syms = program.symbols()?;
    session.check()?;
    let x = program.references()?;
    session.check()?;
    let toolchain = Toolchain::of(image, Some(debug));
    // (A Rust program's advice is in Rust's terms.)
    let rust = is_rust_program(debug, syms);
    let profile = rust.then(|| Settings::read(image, debug, syms, x));
    let link = debug
        .linker_info()
        .ok()
        .flatten()
        .and_then(|i| i.command_line().map(Link::from_command_line));
    let compiled = turbonop_references::compiled::Compiled::of(debug);
    // (Objects compiled without -ffunction-sections leave nothing to judge
    // an ELF link's options by.)
    let unsectioned = link.is_none() && image.elf().is_some() && compiled.no_function_sections();
    let mut judged = link.unwrap_or_else(|| Link::evidence(image, debug, &compiled));
    // wasm-ld collects unreferenced functions and data unless given
    // --no-gc-sections: a module that keeps no function it could have
    // dropped was linked so. (Not data: code can have its address in parts,
    // which the module doesn't say are one's.)
    if link.is_none() && image.wasm().is_some() {
        judged.opt_ref = !x.unreached().into_iter().any(|n| {
            x.graph.nodes()[n as usize].code
                && matches!(x.kept(n), turbonop_references::xref::Kept::Comdat)
        });
    }
    // The analyses below are independent: each runs on its own thread
    // (and most across cores themselves). Their advice is gathered in
    // the same order as ever.
    let fingerprints = || {
        let folds = turbonop_references::fingerprint::foldable(image, model, x);
        // Templates' instantiations alike but for constants, sizes, callees.
        let near = turbonop_references::fingerprint::near_identical(
            image,
            model,
            x,
            &folds,
            family_of(debug),
        );
        (folds.classes, near)
    };
    // (Made before the work that wants them is split: a pool's thread
    // mustn't wait for what is kept.)
    debug.prepare();
    let sites = program.inline_sites().ok();
    // Functions inlined where calls would cost less.
    let inlined = || -> Option<Recommendation> {
        let defined = || -> rustc_hash::FxHashSet<&str> {
            syms.iter()
                .filter(|s| {
                    matches!(
                        s.kind,
                        turbonop_program_model::symbols::SymbolKind::Function
                    )
                })
                .map(|s| turbonop_program_model::templates::strip_parameters(&s.name))
                .collect()
        };
        let (defined, sites) = (defined(), sites.as_deref());
        let sites = sites?;
        let weighed =
            turbonop_advice::inlining::weigh(sites, image.arch(), &|n| defined.contains(n));
        turbonop_advice::recommend::inlining(&weighed, toolchain, image.arch(), rust)
    };
    let pointers_and_strings = || {
        // Pointer-heavy data, whose pointers each cost a relocation.
        let mut data: Vec<(u64, u64, String)> = syms
            .iter()
            .filter(|s| {
                s.size.vm > 0
                    && !matches!(
                        s.kind,
                        turbonop_program_model::symbols::SymbolKind::Function
                    )
            })
            .map(|s| (s.addr, s.addr.saturating_add(s.size.vm), s.name.clone()))
            .collect();
        data.sort_by_key(|s| s.0);
        // (The image's own symbols where the debug information has none.)
        let data = turbonop_size::relocations::merge_symbols(
            turbonop_size::relocations::merge_symbols(
                data,
                crate::relocations::debug_file_symbols(debug, session.slice()),
            ),
            crate::relocations::demangled(turbonop_size::relocations::image_symbols(image), image),
        );
        let relocs = turbonop_size::relocations::relocations(image);
        let pointers = turbonop_advice::recommend::pointer_tables(&relocs, &data, toolchain);
        // The build's paths, and string literals with copies.
        let strings = string_recommendations(image, toolchain, &data, rust);
        (pointers, strings)
    };
    // Exception handling: cleanups nothing can throw through.
    let exceptions = || turbonop_references::exceptions::exceptions(image, x, syms);
    let (((classes, near), duplicates), ((inlined, (pointers, strings)), eh)) = join(
        || {
            join(fingerprints, || {
                findings::duplicate_data(image, debug, syms)
            })
        },
        || join(|| join(inlined, pointers_and_strings), exceptions),
    );
    // (Millions of small allocations, if they aren't kept.)
    turbonop_program::dispose(sites);
    session.check()?;
    // Identical functions matter only if the link didn't fold them.
    let foldable = (!judged.opt_icf).then_some(&classes[..]);
    let mut recs = recommend(x, toolchain, Some(judged), foldable, &duplicates, &compiled);
    recs.extend(turbonop_advice::recommend::identical_data(
        image,
        x,
        &duplicates,
    ));
    recs.extend(inlined);
    recs.extend(pointers);
    recs.extend(strings);
    recs.extend(turbonop_advice::recommend::noexcept(
        x, &eh, toolchain, rust,
    ));
    // Rust's panics and Debug formatting.
    // (A Rust program's: its PDB's publics name its Debug implementations.)
    let debug_impls = if turbonop_advice::recommend::is_rust(syms) {
        turbonop_advice::recommend::debug_impls(debug)
    } else {
        turbonop_hash::Set::default()
    };
    recs.extend(turbonop_advice::recommend::rust(syms, &eh, &debug_impls));
    let needless: rustc_hash::FxHashSet<usize> = eh.needless.iter().copied().collect();
    let (unwind, handlers) = eh.totals();
    let exceptions = (unwind + handlers > 0).then(|| Exceptions {
        unwind_size: unwind,
        handler_size: handlers,
        function_count: eh.functions.len(),
        functions: eh
            .functions
            .iter()
            .enumerate()
            .map(|(i, f)| ExceptionCost {
                name: x.names[f.node as usize].clone(),
                unwind_size: f.unwind,
                handler_size: f.handlers,
                needless: needless.contains(&i),
            })
            .collect(),
    });
    recs.extend(turbonop_advice::recommend::near_identical(
        &near,
        Terms::of(debug, rust),
    ));
    // And what the image's structure says.
    recs.extend(turbonop_advice::recommend::structural(image));
    if let Some(p) = &profile {
        recs = p.in_rusts_terms(recs, toolchain);
        recs.extend(Settings::strip(image));
    }
    Ok(Gathered {
        recommendations: recs,
        toolchain,
        link,
        judged: (!unsectioned && x.unknown.is_none()).then_some(judged),
        unsectioned,
        unknown: x.unknown,
        debug: true,
        profile,
        importers: None,
        exceptions,
    })
}

/// Adds the libraries the image at `path` is linked with that nothing of
/// it uses ([`turbonop_advice::recommend::unused_libraries`]), as its
/// loader finds them ([`turbonop_deps`]): an ELF image's `DT_NEEDED`
/// libraries, found, that define none of its undefined symbols; a Mach-O
/// image's dylibs (not re-exported or upward ones) none of its binds name,
/// unless it binds any by flat namespace (which any library could
/// satisfy).
pub(super) fn with_libraries(
    gathered: &mut Gathered,
    image: &AnyImage<'_>,
    path: &Path,
    slice: turbonop_macho::SliceChoice,
) {
    if gathered.toolchain.as_needed_option().is_none()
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
    if let Some(rec) = turbonop_advice::recommend::unused_libraries(gathered.toolchain, &unused) {
        gathered.add(vec![rec]);
    }
}

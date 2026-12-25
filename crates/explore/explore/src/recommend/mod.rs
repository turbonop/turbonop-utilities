//! Changes to a build that would make an image smaller, each with the
//! bytes it would save (see [`turbonop_advice::recommend`]).

mod gather;
mod importers;

use std::path::{Path, PathBuf};

use serde::{Serialize, Serializer};
use turbonop_advice::cargo_profile::{Settings, Shown};
use turbonop_advice::recommend::Link;
use turbonop_image::AnyImage;
use turbonop_program_model::toolchain::Toolchain;
use turbonop_references::xref::Unknown;

use crate::{Error, Session, managed};
use gather::Gathered;
use importers::Files;

/// Which image, and what is known of it.
#[derive(Clone, Copy, Debug)]
pub struct Request<'a> {
    /// The image.
    pub image: &'a Path,
    /// Its debug information, if it isn't to be found.
    pub debug: Option<&'a Path>,
    /// Executables and libraries that load it, or directories of them
    /// (searched, with their subdirectories, for those that do): what they
    /// import of its exports is kept.
    pub importers: &'a [PathBuf],
    /// The most examples to give of each recommendation, and functions of
    /// what exception handling costs.
    pub limit: usize,
}

impl<'a> Request<'a> {
    /// What would make `image` smaller, with every example.
    pub fn of(image: &'a Path) -> Self {
        Self {
            image,
            debug: None,
            importers: &[],
            limit: usize::MAX,
        }
    }
}

/// The recommendations for an image, with what they were judged by.
#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Response {
    /// Whose terms they are in.
    pub toolchain: Toolchain,
    /// The link's options, if its debug information records them.
    pub link: Option<Link>,
    /// What the link did: its options, or else as the image shows it
    /// ([`Link::evidence`]); `None` without debug information, or when the
    /// image can't show it (see `unsectioned`).
    pub judged: Option<Link>,
    /// Whether every object whose options are recorded was compiled without
    /// `-ffunction-sections` (on ELF): the link could neither collect nor
    /// fold functions, whatever its options.
    pub unsectioned: bool,
    /// Whether there was debug information (else only what the image's
    /// structure and code show).
    pub has_debug: bool,
    /// A Rust program's Cargo profile, as the image shows it.
    pub cargo_profile: Option<CargoProfile>,
    /// How many importers of the image were read, if any were given.
    pub importer_count: Option<usize>,
    /// Whether there were more files to look for importers in than are
    /// looked at.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub importers_cut: bool,
    /// What exception handling costs, if there is debug information and it
    /// costs anything.
    pub exceptions: Option<Exceptions>,
    /// What they would save in all.
    pub saving: u64,
    /// The recommendations, largest saving first.
    pub recommendations: Vec<Recommendation>,
    /// Why what is unreachable can't be known, if it can't: then no saving
    /// from dropping it is among the recommendations.
    #[serde(
        skip_serializing_if = "Option::is_none",
        serialize_with = "unknown_as_text"
    )]
    pub unreachable_unknown: Option<Unknown>,
    /// What wasn't looked for, and why: of a .NET assembly, most of it.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub notes: Vec<String>,
}

/// The Cargo profile a Rust program was built with.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CargoProfile {
    /// The settings it shows.
    pub settings: Vec<Shown>,
    /// The crates compiled in several codegen units, the most units first.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub codegen_units: Vec<CodegenUnits>,
    /// Those it doesn't.
    pub not_shown: Vec<&'static str>,
}

/// A crate compiled in several codegen units.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CodegenUnits {
    /// The crate.
    pub name: String,
    /// How many, at least.
    pub unit_count: u32,
}

/// One recommendation.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Recommendation {
    /// What kind it is (see [`turbonop_advice::recommend::Recommendation`]).
    pub kind: &'static str,
    /// What to do.
    pub advice: String,
    /// The bytes it would save (in memory; at least).
    pub saving: u64,
    /// How many examples there are (the request limits those given).
    pub example_count: usize,
    /// What it would remove or shrink, largest first.
    pub examples: Vec<Example>,
}

/// What a recommendation would remove or shrink.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Example {
    /// Its name.
    pub name: String,
    /// Its size.
    pub size: u64,
}

/// What exception handling costs an image.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Exceptions {
    /// The functions' unwind information, in bytes; of a WebAssembly
    /// module, the instructions that say what is caught.
    pub unwind_size: u64,
    /// Their handlers' data; of a WebAssembly module, their handlers' code.
    pub handler_size: u64,
    /// How many functions have any (the request limits those given).
    pub function_count: usize,
    /// Each, the most costly first.
    pub functions: Vec<ExceptionCost>,
}

/// What exception handling costs a function.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ExceptionCost {
    /// The function.
    pub name: String,
    /// Its unwind information, in bytes.
    pub unwind_size: u64,
    /// Its handlers' data.
    pub handler_size: u64,
    /// Whether it has cleanups that nothing it calls can throw through.
    pub needless: bool,
}

#[expect(
    clippy::ref_option,
    reason = "serde gives a member's serializer a reference to it"
)]
fn unknown_as_text<S: Serializer>(
    unknown: &Option<Unknown>,
    serializer: S,
) -> Result<S::Ok, S::Error> {
    match unknown {
        Some(why) => serializer.collect_str(why),
        None => serializer.serialize_none(),
    }
}

/// Finds what would make `request`'s image smaller: without debug
/// information (none given, and none found), what its structure and code
/// show.
///
/// # Errors
///
/// An image, its debug information, or an importer that can't be read.
pub fn compute(session: &Session, request: &Request<'_>) -> Result<Response, Error> {
    session.check()?;
    let files = match request.importers {
        [] => None,
        paths => Some(Files::at(session, paths)?),
    };
    let finish = |mut gathered: Gathered, image: &AnyImage<'_>| -> Result<Response, Error> {
        session.check()?;
        importers::with_exports(&mut gathered, image, request.image, files.as_ref());
        session.check()?;
        gather::with_libraries(&mut gathered, image, request.image, session.slice());
        let cut = files.as_ref().is_some_and(|f| f.cut);
        Ok(response(gathered, cut, request.limit))
    };
    let opened = session.open_or_infer(request.image, request.debug)?;
    let program = opened.program()?;
    let gathered = if opened.missing_debug().is_some() {
        let mut gathered = gather::structural_only(&program.image);
        match gather::by_its_code(session, &program) {
            Ok(more) => gathered.add(more),
            // (Of code that can't be read, for a processor not known say,
            // there is its structure still.)
            Err(Error::Program(_)) => {}
            Err(e) => return Err(e),
        }
        gathered
    } else if program.debug.clr().is_some()
        || program.debug.bytecode().is_some()
        || program.debug.bitcode().is_some()
    {
        let assembly = program.debug.clr().and_then(|c| c.image());
        let name = assembly.and_then(|i| i.metadata().assembly_name());
        let users = files.as_ref().zip(name).map(|(f, name)| f.users_of(&name));
        session.check()?;
        gather::of_a_managed_program(session, &program, users.as_ref())?
    } else {
        gather::recommendations(session, &program)?
    };
    let mut found = finish(gathered, &program.image);
    if let Ok(found) = &mut found {
        found
            .notes
            .extend(managed::note(&program, managed::RECOMMENDATIONS));
    }
    // (Freeing a big program's analyses takes seconds.)
    turbonop_program::dispose(program);
    turbonop_program::dispose(opened);
    found
}

/// What was gathered, as it is answered: the largest saving first, with
/// `limit` examples of each.
fn response(gathered: Gathered, importers_cut: bool, limit: usize) -> Response {
    let mut recommendations = gathered.recommendations;
    recommendations.sort_by_key(|r| std::cmp::Reverse(r.saving));
    Response {
        toolchain: gathered.toolchain,
        link: gathered.link,
        judged: gathered.judged,
        unsectioned: gathered.unsectioned,
        has_debug: gathered.debug,
        cargo_profile: gathered.profile.as_ref().map(cargo_profile),
        importer_count: gathered.importers,
        importers_cut,
        exceptions: gathered.exceptions.map(|mut e| {
            e.functions.truncate(limit);
            e
        }),
        saving: recommendations.iter().map(|r| r.saving).sum(),
        recommendations: recommendations
            .into_iter()
            .map(|r| Recommendation {
                kind: r.kind,
                advice: r.advice,
                saving: r.saving,
                example_count: r.examples.len(),
                examples: r
                    .examples
                    .into_iter()
                    .take(limit)
                    .map(|(name, size)| Example { name, size })
                    .collect(),
            })
            .collect(),
        unreachable_unknown: gathered.unknown,
        notes: Vec::new(),
    }
}

fn cargo_profile(settings: &Settings) -> CargoProfile {
    CargoProfile {
        settings: settings.shown(),
        codegen_units: (settings.codegen_units.iter())
            .map(|(name, unit_count)| CodegenUnits {
                name: name.clone(),
                unit_count: *unit_count,
            })
            .collect(),
        not_shown: settings.unsaid(),
    }
}

//! The exploit mitigations an image was built with, and the compilers and
//! options its objects were (see [`turbonop_hardening`]).

use std::collections::BTreeMap;
use std::path::Path;

use serde::{Serialize, Serializer};
use turbonop_hardening::builds::{self, Severity};
use turbonop_hardening::{Check, toolchain};
use turbonop_image::AnyImage;
use turbonop_mmap::Mmap;

use crate::{Error, Session};

/// Which image, and whether how its objects were built is asked too.
#[derive(Clone, Copy, Debug)]
pub struct Request<'a> {
    /// The image.
    pub image: &'a Path,
    /// Its debug information, if it isn't to be found: what the audit
    /// reads.
    pub debug: Option<&'a Path>,
    /// Whether to give the compilers and options its objects were built
    /// with, and the tools that linked it.
    pub audit: bool,
}

/// How an image was built.
#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Response {
    /// The image, as it was given.
    pub path: String,
    /// Its format: `pe`, `elf`, `macho`, or `wasm`.
    pub format: &'static str,
    /// The mitigations: each on, off, not applicable, or, where the image
    /// doesn't show it, not known, with why.
    pub checks: Vec<Check>,
    /// What it was built with, if asked for, and if it says any of it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub audit: Option<Audit>,
    /// Why its objects' builds can't be known (then `audit`, if there is
    /// one, has none), if they can't.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub audit_error: Option<String>,
}

/// What an image was built with.
#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Audit {
    /// How many objects its debug information describes.
    pub object_count: usize,
    /// The options they were built with, by name; and `compiler`.
    pub compiler_options: Vec<BuildOption>,
    /// Each object's build.
    pub builds: Vec<Build>,
    /// What is recorded of the link, by the image itself (see
    /// [`toolchain::recorded`]) and by a PDB (`cwd`, `exe`, `pdb`, `cmd`):
    /// names and values, a name more than once if several tools have it.
    #[serde(skip_serializing_if = "Vec::is_empty", serialize_with = "by_name")]
    pub linker_options: Vec<(String, String)>,
}

/// An option, and what objects were built with it.
#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct BuildOption {
    /// The option.
    pub option: String,
    /// What it means that objects differ in it.
    pub severity: Severity,
    /// Its values, the most common first.
    pub values: Vec<Value>,
    /// How many objects it could have been recorded for, and wasn't.
    pub unrecorded_count: usize,
}

/// A value of an option, and the objects built with it.
#[derive(Clone, Debug, Serialize)]
pub struct Value {
    /// The value.
    pub value: String,
    /// The objects.
    pub objects: Vec<String>,
    /// Each one's library, where it came from one.
    pub libraries: Vec<String>,
}

/// How an object was built; none of what isn't recorded.
#[derive(Clone, Debug, Serialize)]
pub struct Build {
    /// The object.
    pub object: String,
    /// The library it came from.
    pub library: Option<String>,
    /// Its compiler, and that's version.
    pub compiler: Option<String>,
    /// Its source language.
    pub language: Option<String>,
    /// Whether a compiler built it: not the linker, or an assembler.
    pub compiled: bool,
    /// Its source file.
    pub source: Option<String>,
    /// The directory it was built in.
    pub directory: Option<String>,
    /// The program that built it.
    pub tool: Option<String>,
    /// The PDB its compiler wrote.
    pub pdb: Option<String>,
    /// The command line.
    pub command: Option<String>,
    /// The options that matter, by name.
    #[serde(serialize_with = "names_and_values")]
    pub options: BTreeMap<String, String>,
}

/// The record of the link: names and values, a name's several values
/// together (as Mach-O's tools of two commands).
fn by_name<S: Serializer>(linker: &[(String, String)], serializer: S) -> Result<S::Ok, S::Error> {
    let mut members: Vec<(&str, String)> = Vec::new();
    for (name, value) in linker {
        match members.iter_mut().find(|m| m.0 == name) {
            None => members.push((name, value.clone())),
            Some((_, values)) if values.split("; ").any(|v| v == value) => {}
            Some((_, values)) => {
                values.push_str("; ");
                values.push_str(value);
            }
        }
    }
    serializer.collect_seq(members.iter().map(|(name, value)| Named { name, value }))
}

fn names_and_values<S: Serializer>(
    options: &BTreeMap<String, String>,
    serializer: S,
) -> Result<S::Ok, S::Error> {
    serializer.collect_seq(options.iter().map(|(name, value)| Named { name, value }))
}

/// A name and its value, as they are serialized.
#[derive(Serialize)]
struct Named<'a> {
    name: &'a str,
    value: &'a str,
}

/// Says how `request`'s image was built.
///
/// # Errors
///
/// An image that can't be read. (Of an audit it has no debug information
/// for, [`Response::audit_error`].)
pub fn compute(session: &Session, request: &Request<'_>) -> Result<Response, Error> {
    session.check()?;
    let path = request.image;
    let map = Mmap::open(path).map_err(turbonop_program::Error::io(path))?;
    let image = AnyImage::parse_with(&map, session.slice())
        .map_err(turbonop_program::Error::format(path))?;
    let (format, checks) = turbonop_hardening::check(&image);
    session.check()?;
    let mut response = Response {
        path: path.display().to_string(),
        format,
        checks,
        audit: None,
        audit_error: None,
    };
    if request.audit {
        let mut linker = toolchain::recorded(&image);
        let builds = match builds::read(path, request.debug, session.slice()) {
            Ok((builds, recorded)) => {
                linker.extend(recorded);
                builds
            }
            Err(why) => {
                response.audit_error = Some(why.to_string());
                Vec::new()
            }
        };
        if response.audit_error.is_none() || !linker.is_empty() {
            response.audit = Some(audit(builds, linker));
        }
    }
    Ok(response)
}

fn audit(builds: Vec<builds::Build>, linker: Vec<(String, String)>) -> Audit {
    let with_compiler = builds.iter().filter(|b| !b.compiler.is_empty());
    let recorded = with_compiler.clone().count();
    let compiled = with_compiler.filter(|b| b.compiled()).count();
    let options = builds::spread(&builds)
        .into_iter()
        .map(|(option, values)| {
            // (The linker's and assemblers' objects have no compiler options.)
            let population = match option.as_str() {
                "compiler" | "language" => recorded,
                _ => compiled,
            };
            let known: usize = values.iter().map(|v| v.1.len()).sum();
            let names = |of: &[usize], name: fn(&builds::Build) -> &String| -> Vec<String> {
                of.iter().map(|&i| name(&builds[i]).clone()).collect()
            };
            BuildOption {
                severity: builds::severity(&option),
                unrecorded_count: population.saturating_sub(known),
                values: values
                    .into_iter()
                    .map(|(value, objects)| Value {
                        value,
                        objects: names(&objects, |b| &b.object),
                        libraries: names(&objects, |b| &b.library),
                    })
                    .collect(),
                option,
            }
        })
        .collect();
    Audit {
        object_count: builds.len(),
        compiler_options: options,
        builds: builds.into_iter().map(build).collect(),
        linker_options: linker,
    }
}

fn build(b: builds::Build) -> Build {
    let known = |text: String| Some(text).filter(|t| !t.is_empty());
    Build {
        language: b.options.get("language").cloned().and_then(known),
        compiled: b.compiled(),
        // (A module not from a library names its object twice.)
        library: known(b.library).filter(|l| *l != b.object),
        object: b.object,
        compiler: known(b.compiler),
        source: known(b.source),
        directory: known(b.cwd),
        tool: known(b.tool),
        pdb: known(b.pdb),
        command: known(b.command),
        options: b.options,
    }
}

//! What wastes space in an image: duplicate data, families of templates'
//! instances, and wasteful virtual functions (see
//! [`turbonop_advice::findings`]); and what changed of it from a base.
//!
//! (Its members' names have underscores as they are serialized, not camel
//! case: an editor's page of them reads them so.)

use std::path::Path;
use std::sync::Arc;

use serde::{Serialize, Serializer};
use turbonop_advice::cargo_profile;
use turbonop_advice::findings::{self, Compared, DuplicateData, TemplateFamily, WastefulVirtual};
use turbonop_debuginfo::Compiland;
use turbonop_program::{Program, cache};
use turbonop_program_model::Size;

use crate::types::Base;
use crate::{Address, Error, Session, managed};

/// Which image, and how much of what is found.
#[derive(Clone, Copy, Debug)]
pub struct Request<'a> {
    /// The image.
    pub image: &'a Path,
    /// Its debug information, if it isn't to be found.
    pub debug: Option<&'a Path>,
    /// The build to compare it with: then only what changed is given.
    pub base: Option<Base<'a>>,
    /// Whether COM classes' virtual functions count, which are interfaces
    /// that other code calls.
    pub com: bool,
    /// How many of each finding to give.
    pub limit: usize,
}

impl<'a> Request<'a> {
    /// All that wastes space in `image`, but for COM classes'.
    pub fn of(image: &'a Path) -> Self {
        Self {
            image,
            debug: None,
            base: None,
            com: false,
            limit: usize::MAX,
        }
    }
}

/// What was found. It serializes as what it holds.
#[derive(Clone, Debug, Serialize)]
#[serde(untagged)]
pub enum Response {
    /// Of an image.
    Findings(Findings),
    /// Of an image compared with a base.
    Changes(Changes),
}

/// What wastes space in an image.
#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Findings {
    /// Whether it is a Rust program (its advice is in Rust's terms).
    pub rust: bool,
    /// Whether it is .NET's: its templates are generic types and methods.
    pub dotnet: bool,
    /// Variables with a copy in each of several compilands.
    pub duplicate_data: Duplicates,
    /// Templates' instances.
    pub template_families: Families,
    /// Virtual functions that needn't be.
    pub wasteful_virtuals: Virtuals,
    /// Of a class file, a DEX file, or an archive of them: what of its
    /// packaging does, by kind.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub packaging: Option<Vec<Packaging>>,
    /// That no debug information was found, and what the answer rests on
    /// instead, if so.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub notes: Vec<String>,
}

/// What of its packaging wastes space in a file of bytecode, of one kind.
#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Packaging {
    /// Which kind (see [`turbonop_advice::packaging::Kind`]).
    pub kind: &'static str,
    /// It, for people.
    pub title: &'static str,
    /// What can be done about it.
    pub advice: &'static str,
    /// How many there are (the request limits those given).
    pub count: usize,
    /// What they waste, in bytes of the file.
    pub wasted_file: u64,
    /// Whether some of that is a share of a compressed size, which is an
    /// estimate.
    pub is_estimate: bool,
    /// Each, the most wasteful first.
    pub items: Vec<Packaged>,
}

/// A file, a class, or a kind of processor whose files are.
#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Packaged {
    /// Its name.
    pub name: String,
    /// What it wastes, in bytes of the file.
    pub wasted_file: u64,
    /// Whether that is a share of a compressed size.
    pub is_estimate: bool,
    /// The files it is in, or that are the same.
    pub paths: Vec<String>,
    /// More of it.
    pub detail: String,
}

/// Variables with several copies.
#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Duplicates {
    /// Whether what was read records them at all: if not, those given are not
    /// all there are, and none means nothing.
    pub known: bool,
    /// How many there are (the request limits those given).
    pub count: usize,
    /// The bytes in the file that all copies but one of each take.
    pub wasted_file: u64,
    /// In memory.
    pub wasted_vm: u64,
    /// The variables, the most wasteful first.
    pub items: Vec<Duplicate>,
}

/// A variable with several copies.
#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Duplicate {
    /// Its name.
    pub name: String,
    /// One copy's size in the file.
    pub file: u64,
    /// In memory.
    pub vm: u64,
    /// How many copies there are.
    pub copy_count: usize,
    /// The bytes in the file that all but one take.
    pub wasted_file: u64,
    /// In memory.
    pub wasted_vm: u64,
    /// Each copy: where, and whose.
    pub compilands: Vec<Copy>,
}

/// A copy of a variable.
#[derive(Clone, Debug, Serialize)]
pub struct Copy {
    /// Where it is, from the image's start.
    pub rva: Address,
    /// The compiland it is of (none is known without debug information).
    pub compiland: Option<String>,
    /// The library that came from, if it is known to be from one.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub library: Option<String>,
}

/// Templates with several instances.
#[derive(Clone, Debug, Serialize)]
pub struct Families {
    /// Whether what was read records them at all: if not, those given are not
    /// all there are, and none means nothing.
    pub known: bool,
    /// How many there are (the request limits those given).
    pub count: usize,
    /// Their instances' size, in the file or in memory, whichever is more.
    pub size: u64,
    /// The templates, the largest first.
    pub items: Vec<Family>,
}

/// A template's instances.
#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Family {
    /// Its name, without arguments.
    pub family: String,
    /// How many there are.
    pub instance_count: usize,
    /// Their size in the file.
    pub file: u64,
    /// In memory.
    pub vm: u64,
    /// The largest one's name.
    pub largest: String,
    /// Its size, in the file or in memory, whichever is more.
    pub largest_size: u64,
    /// How alike their code is, 0 to 1 (see [`TemplateFamily::similarity`]).
    #[serde(serialize_with = "three_decimals")]
    pub similarity: Option<f32>,
    /// Its functions' names, the largest first, to compare: all, if all
    /// that was found is asked for, else the first 50.
    pub functions: Vec<String>,
    /// How many functions it has.
    pub function_count: usize,
}

/// Classes with virtual functions that needn't be.
#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Virtuals {
    /// Whether what was read records them at all: if not, those given are not
    /// all there are, and none means nothing.
    pub known: bool,
    /// How many there are (the request limits those given).
    pub count: usize,
    /// The bytes their tables' needless slots take.
    pub wasted: u64,
    /// How many COM classes have some: counted above, and given, only if
    /// asked for.
    pub com_count: usize,
    /// The bytes of those's.
    pub com_wasted: u64,
    /// The classes, the most wasteful first.
    pub items: Vec<Virtual>,
}

/// A class with virtual functions that needn't be.
#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Virtual {
    /// The class.
    pub class: String,
    /// The bytes the needless slots take.
    pub wasted: u64,
    /// What each takes, in its table and in those of the classes derived
    /// from it.
    pub per_slot: u64,
    /// Pure functions one derived class alone implements.
    pub pure_with_one_override: Vec<String>,
    /// Functions no derived class overrides.
    pub never_overridden: Vec<String>,
    /// Whether it is a COM class.
    pub com: bool,
}

/// What changed from a base.
#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Changes {
    /// The bytes duplicate variables waste in the file.
    pub duplicate_data: Changed,
    /// The bytes templates' instances take.
    pub template_families: Changed,
    /// The bytes needless virtual functions' slots take.
    pub wasteful_virtuals: Changed,
    /// Of files of bytecode: the bytes their packaging wastes, by kind.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub packaging: Option<Vec<PackagingChanged>>,
    /// Each build no debug information was found for, and what the answer
    /// rests on instead.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub notes: Vec<String>,
}

/// What of their packaging wastes space in two builds, of one kind.
#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PackagingChanged {
    /// Which kind (see [`turbonop_advice::packaging::Kind`]).
    pub kind: &'static str,
    /// It, for people.
    pub title: &'static str,
    /// What changed.
    #[serde(flatten)]
    pub changed: Changed,
}

/// One kind of finding in two builds.
#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Changed {
    /// Whether what was read of both builds records them at all.
    pub known: bool,
    /// Its bytes in the base.
    pub old: u64,
    /// Its bytes now.
    pub new: u64,
    /// How many items changed (the request limits those given).
    pub changed_count: usize,
    /// Those, the largest change first.
    pub changes: Vec<Change>,
}

/// One item of a finding in two builds: `None` in the one it isn't in.
#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Change {
    /// Its name.
    pub name: String,
    /// Its bytes in the base.
    pub old: Option<u64>,
    /// Its bytes now.
    pub new: Option<u64>,
    /// How many there were (copies, instances, or functions).
    pub old_count: Option<usize>,
    /// How many there are.
    pub new_count: Option<usize>,
}

impl Change {
    /// By how many bytes it grew.
    pub fn delta(&self) -> i128 {
        i128::from(self.new.unwrap_or(0)) - i128::from(self.old.unwrap_or(0))
    }
}

/// A share as it is serialized: three decimals are all that mean anything.
#[expect(
    clippy::ref_option,
    reason = "serde gives a member's serializer a reference to it"
)]
fn three_decimals<S: Serializer>(share: &Option<f32>, serializer: S) -> Result<S::Ok, S::Error> {
    share
        .map(|s| (f64::from(s) * 1000.0).round() / 1000.0)
        .serialize(serializer)
}

/// Finds what wastes space in `request`'s image, or what changed of it.
///
/// # Errors
///
/// An image that can't be read.
pub fn compute(session: &Session, request: &Request<'_>) -> Result<Response, Error> {
    let opened = session.open_or_infer(request.image, request.debug)?;
    let program = opened.program()?;
    let new = find(session, &program)?;
    let Some(base) = request.base else {
        let modules = program.debug.compilands().map_err(Error::unread(&opened))?;
        let modules = turbonop_program_model::libraries::with_libraries(modules, program.model()?);
        let compiland = |index: u32| modules.get(index as usize);
        let rust = cargo_profile::is_rust_program(&program.debug, program.symbols()?);
        return Ok(Response::Findings(Findings {
            rust,
            dotnet: program.debug.clr().is_some() || program.debug.native_aot().is_some(),
            duplicate_data: duplicates(&new, request.limit, &compiland),
            template_families: families(&new, request.limit),
            wasteful_virtuals: virtuals(&new, request),
            packaging: program
                .debug
                .bytecode()
                .map(|_| packaging(&new, request.limit)),
            notes: managed::with(
                crate::session::notes(&opened),
                &program,
                managed::findings(&program),
            ),
        }));
    };
    let base = session.open_or_infer(base.image, base.debug)?;
    let (old, was_bytecode) = {
        let program = base.program()?;
        let is_bytecode = program.debug.bytecode().is_some();
        (find(session, &program)?, is_bytecode)
    };
    let is_bytecode = was_bytecode || program.debug.bytecode().is_some();
    let (was, is) = (old.known, new.known);
    let compared = findings::compare(&new, &old, request.com);
    Ok(Response::Changes(Changes {
        duplicate_data: changed(
            compared.duplicates,
            was.duplicates && is.duplicates,
            request.limit,
        ),
        template_families: changed(
            compared.families,
            was.families && is.families,
            request.limit,
        ),
        wasteful_virtuals: changed(
            compared.virtuals,
            was.virtuals && is.virtuals,
            request.limit,
        ),
        packaging: is_bytecode.then(|| {
            let kinds = compared.packaging.into_iter();
            kinds
                .map(|(kind, c)| PackagingChanged {
                    kind: kind.name(),
                    title: kind.title(),
                    changed: changed(c, true, request.limit),
                })
                .collect()
        }),
        notes: [&opened, &base]
            .into_iter()
            .flat_map(crate::session::notes)
            .collect(),
    }))
}

/// What was found of it: kept, or looked for.
fn find(session: &Session, program: &Program<'_>) -> Result<Arc<findings::Findings>, Error> {
    let symbols = program.symbols()?;
    session.check()?;
    let find = || {
        let found = findings::find(&program.image, &program.debug, symbols);
        Ok::<_, Error>(found)
    };
    let found = cache::remember(&program.files(), session.slice(), "findings", find)?;
    session.check()?;
    Ok(found)
}

fn duplicates<'a>(
    found: &findings::Findings,
    limit: usize,
    compiland: &dyn Fn(u32) -> Option<&'a Compiland>,
) -> Duplicates {
    let all: &[DuplicateData] = &found.duplicates;
    let wasted = all.iter().fold(Size::default(), |sum, d| sum + d.wasted());
    let duplicate = |d: &DuplicateData| Duplicate {
        name: d.name.clone(),
        file: d.size.file,
        vm: d.size.vm,
        copy_count: d.copies.len(),
        wasted_file: d.wasted().file,
        wasted_vm: d.wasted().vm,
        compilands: d
            .copies
            .iter()
            .map(|&(address, index)| {
                let of = index.and_then(compiland);
                // (An object linked by itself is its own library in a PDB.)
                let library = of.filter(|c| !c.library.is_empty() && c.library != c.name);
                Copy {
                    rva: Address(address),
                    compiland: of.map(|c| c.name.clone()),
                    library: library.map(|c| c.library.clone()),
                }
            })
            .collect(),
    };
    Duplicates {
        known: found.known.duplicates,
        count: all.len(),
        wasted_file: wasted.file,
        wasted_vm: wasted.vm,
        items: all.iter().take(limit).map(duplicate).collect(),
    }
}

/// The most functions given of a template, unless all that was found is
/// asked for.
const MAX_FUNCTIONS: usize = 50;

fn families(found: &findings::Findings, limit: usize) -> Families {
    let all: &[TemplateFamily] = &found.families;
    let size = all.iter().fold(Size::default(), |sum, f| sum + f.size);
    let functions = if limit == usize::MAX {
        usize::MAX
    } else {
        MAX_FUNCTIONS
    };
    let family = |f: &TemplateFamily| Family {
        family: f.family.clone(),
        instance_count: f.instances,
        file: f.size.file,
        vm: f.size.vm,
        largest: f.largest.0.clone(),
        largest_size: f.largest.1.file.max(f.largest.1.vm),
        similarity: f.similarity,
        functions: f
            .functions
            .iter()
            .take(functions)
            .map(|(name, _)| name.clone())
            .collect(),
        function_count: f.functions.len(),
    };
    Families {
        known: found.known.families,
        count: all.len(),
        size: size.file.max(size.vm),
        items: all.iter().take(limit).map(family).collect(),
    }
}

fn virtuals(found: &findings::Findings, request: &Request<'_>) -> Virtuals {
    let all: &[WastefulVirtual] = &found.virtuals;
    let wasted = |of: &[&WastefulVirtual]| of.iter().map(|v| v.wasted()).sum();
    let com: Vec<&WastefulVirtual> = all.iter().filter(|v| v.com).collect();
    let counted: Vec<&WastefulVirtual> = all.iter().filter(|v| request.com || !v.com).collect();
    Virtuals {
        known: found.known.virtuals,
        count: counted.len(),
        wasted: wasted(&counted),
        com_count: com.len(),
        com_wasted: wasted(&com),
        items: counted
            .into_iter()
            .take(request.limit)
            .map(|v| Virtual {
                class: v.class.clone(),
                wasted: v.wasted(),
                per_slot: v.per_slot,
                pure_with_one_override: v.pure_with_one_override.clone(),
                never_overridden: v.unoverridden.clone(),
                com: v.com,
            })
            .collect(),
    }
}

fn packaging(found: &findings::Findings, limit: usize) -> Vec<Packaging> {
    let groups = found.packaging.iter().map(|g| Packaging {
        kind: g.kind.name(),
        title: g.kind.title(),
        advice: g.kind.advice(),
        count: g.items.len(),
        wasted_file: g.size(),
        is_estimate: g.is_share(),
        items: g
            .items
            .iter()
            .take(limit)
            .map(|i| Packaged {
                name: i.name.clone(),
                wasted_file: i.size,
                is_estimate: i.is_share,
                paths: i.places.clone(),
                detail: i.detail.clone(),
            })
            .collect(),
    });
    groups.collect()
}

fn changed(compared: Compared, known: bool, limit: usize) -> Changed {
    Changed {
        known,
        old: compared.base,
        new: compared.new,
        changed_count: compared.changes.len(),
        changes: compared
            .changes
            .into_iter()
            .take(limit)
            .map(|c| Change {
                name: c.name,
                old: c.base.map(|b| b.0),
                new: c.new.map(|n| n.0),
                old_count: c.base.map(|b| b.1),
                new_count: c.new.map(|n| n.1),
            })
            .collect(),
    }
}

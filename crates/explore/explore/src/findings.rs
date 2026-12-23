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
use turbonop_program::{Program, cache};
use turbonop_program_model::Size;

use crate::types::Base;
use crate::{Address, Error, Session};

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
pub struct Findings {
    /// Whether it is a Rust program (its advice is in Rust's terms).
    pub rust: bool,
    /// Variables with a copy in each of several compilands.
    pub duplicate_data: Duplicates,
    /// Templates' instances.
    pub template_families: Families,
    /// Virtual functions that needn't be.
    pub wasteful_virtuals: Virtuals,
}

/// Variables with several copies.
#[derive(Clone, Debug, Serialize)]
pub struct Duplicates {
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
pub struct Duplicate {
    /// Its name.
    pub name: String,
    /// One copy's size in the file.
    pub file_size: u64,
    /// In memory.
    pub vm_size: u64,
    /// How many copies there are.
    pub copies: usize,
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
    /// The compiland it is of.
    pub compiland: String,
}

/// Templates with several instances.
#[derive(Clone, Debug, Serialize)]
pub struct Families {
    /// How many there are (the request limits those given).
    pub count: usize,
    /// Their instances' size, in the file or in memory, whichever is more.
    pub size: u64,
    /// The templates, the largest first.
    pub items: Vec<Family>,
}

/// A template's instances.
#[derive(Clone, Debug, Serialize)]
pub struct Family {
    /// Its name, without arguments.
    pub family: String,
    /// How many there are.
    pub instances: usize,
    /// Their size in the file.
    pub file_size: u64,
    /// In memory.
    pub vm_size: u64,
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
pub struct Virtuals {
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
pub struct Changes {
    /// The bytes duplicate variables waste in the file.
    pub duplicate_data: Changed,
    /// The bytes templates' instances take.
    pub template_families: Changed,
    /// The bytes needless virtual functions' slots take.
    pub wasteful_virtuals: Changed,
}

/// One kind of finding in two builds.
#[derive(Clone, Debug, Serialize)]
pub struct Changed {
    /// Its bytes in the base.
    pub base: u64,
    /// Its bytes now.
    pub new: u64,
    /// How many items changed (the request limits those given).
    pub changed: usize,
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
    pub base: Option<u64>,
    /// Its bytes now.
    pub new: Option<u64>,
    /// How many there were (copies, instances, or functions).
    pub base_count: Option<usize>,
    /// How many there are.
    pub new_count: Option<usize>,
}

impl Change {
    /// By how many bytes it grew.
    pub fn delta(&self) -> i128 {
        i128::from(self.new.unwrap_or(0)) - i128::from(self.base.unwrap_or(0))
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
/// An image that can't be read, or has no debug information.
pub fn compute(session: &Session, request: &Request<'_>) -> Result<Response, Error> {
    let opened = session.open(request.image, request.debug)?;
    let program = opened.program()?;
    let new = find(session, &program)?;
    let Some(base) = request.base else {
        let modules = program.debug.compilands().map_err(Error::unread(&opened))?;
        let compiland = |index: u32| {
            modules
                .get(index as usize)
                .map_or_else(String::new, |m| m.name.clone())
        };
        let rust = cargo_profile::is_rust_program(&program.debug, program.symbols()?);
        return Ok(Response::Findings(Findings {
            rust,
            duplicate_data: duplicates(&new.duplicates, request.limit, &compiland),
            template_families: families(&new.families, request.limit),
            wasteful_virtuals: virtuals(&new.virtuals, request),
        }));
    };
    let base = session.open(base.image, base.debug)?;
    let old = find(session, &base.program()?)?;
    let compared = findings::compare(&new, &old, request.com);
    Ok(Response::Changes(Changes {
        duplicate_data: changed(compared.duplicates, request.limit),
        template_families: changed(compared.families, request.limit),
        wasteful_virtuals: changed(compared.virtuals, request.limit),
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

fn duplicates(
    all: &[DuplicateData],
    limit: usize,
    compiland: &dyn Fn(u32) -> String,
) -> Duplicates {
    let wasted = all.iter().fold(Size::default(), |sum, d| sum + d.wasted());
    let duplicate = |d: &DuplicateData| Duplicate {
        name: d.name.clone(),
        file_size: d.size.file,
        vm_size: d.size.vm,
        copies: d.copies.len(),
        wasted_file: d.wasted().file,
        wasted_vm: d.wasted().vm,
        compilands: d
            .copies
            .iter()
            .map(|&(address, index)| Copy {
                rva: Address(address),
                compiland: compiland(index),
            })
            .collect(),
    };
    Duplicates {
        count: all.len(),
        wasted_file: wasted.file,
        wasted_vm: wasted.vm,
        items: all.iter().take(limit).map(duplicate).collect(),
    }
}

/// The most functions given of a template, unless all that was found is
/// asked for.
const MAX_FUNCTIONS: usize = 50;

fn families(all: &[TemplateFamily], limit: usize) -> Families {
    let size = all.iter().fold(Size::default(), |sum, f| sum + f.size);
    let functions = if limit == usize::MAX {
        usize::MAX
    } else {
        MAX_FUNCTIONS
    };
    let family = |f: &TemplateFamily| Family {
        family: f.family.clone(),
        instances: f.instances,
        file_size: f.size.file,
        vm_size: f.size.vm,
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
        count: all.len(),
        size: size.file.max(size.vm),
        items: all.iter().take(limit).map(family).collect(),
    }
}

fn virtuals(all: &[WastefulVirtual], request: &Request<'_>) -> Virtuals {
    let wasted = |of: &[&WastefulVirtual]| of.iter().map(|v| v.wasted()).sum();
    let com: Vec<&WastefulVirtual> = all.iter().filter(|v| v.com).collect();
    let counted: Vec<&WastefulVirtual> = all.iter().filter(|v| request.com || !v.com).collect();
    Virtuals {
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

fn changed(compared: Compared, limit: usize) -> Changed {
    Changed {
        base: compared.base,
        new: compared.new,
        changed: compared.changes.len(),
        changes: compared
            .changes
            .into_iter()
            .take(limit)
            .map(|c| Change {
                name: c.name,
                base: c.base.map(|b| b.0),
                new: c.new.map(|n| n.0),
                base_count: c.base.map(|b| b.1),
                new_count: c.new.map(|n| n.1),
            })
            .collect(),
    }
}

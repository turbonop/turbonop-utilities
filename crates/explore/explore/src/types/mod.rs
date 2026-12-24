//! The classes, structures, and unions of a program (from its PDB, or its
//! DWARF): their layouts and the bytes their padding wastes, where they are
//! defined, what refers to them, the code and data each owns, how two
//! builds' differ, and what function templates' instances take.

mod catalog;
mod diff;
mod layout;
mod layout_diff;
mod list;
mod names;
mod owned;
mod references;
mod templates;

pub use diff::{Changed, Diff, TypeSize};
pub use layout::{Layout, Part, Variant, VariantPart, When};
pub use layout_diff::{
    Change, LayoutDiff, Outline, PartDiff, VariantDiff, VariantPartDiff, VariantState,
};
pub use list::{ByCode, List, Listed, Page, PageRequest, Row, Sort, TypeCode};
pub use owned::{Owned, OwnedSymbol};
pub use references::{Holder, HolderKind, Named, References};
pub use templates::{Body, Copy, Template, Templates};
pub use turbonop_debuginfo::layout::PartKind;

use std::path::Path;

use serde::Serialize;
use turbonop_debuginfo::{DebugInfo, TypeRef};
use turbonop_mmap::Mmap;

use crate::{Error, Session};
use catalog::{Catalog, with_catalog};
pub(crate) use catalog::{answering, containing};
use owned::Code;

/// What is asked of a program's types.
#[derive(Clone, Copy, Debug)]
pub struct Request<'a> {
    /// The image; or a PDB, or a file of DWARF.
    pub image: &'a Path,
    /// Its debug information, if it isn't to be found.
    pub debug: Option<&'a Path>,
    /// What of them.
    pub question: Question<'a>,
}

/// What of a program's types. (`limit`: how many to list, at most.)
#[derive(Clone, Copy, Debug)]
pub enum Question<'a> {
    /// All of them, the most wasteful first.
    List {
        /// See above.
        limit: usize,
    },
    /// Those with a text in their names, in an order, from one on: what a
    /// viewer shows.
    Page(PageRequest<'a>),
    /// One's layout.
    Layout {
        /// Which.
        of: Which<'a>,
        /// Whether to say what it owns, too (its code, and its data).
        owned: bool,
    },
    /// How one's layout differs from what it was in another build.
    LayoutDiff {
        /// Which (as [`Which::Name`]).
        name: &'a str,
        /// The build before.
        base: Base<'a>,
    },
    /// Where one is defined (its name, as [`Which::Name`]).
    Definition(&'a str),
    /// What refers to one (its name, as [`Which::Name`]).
    References(&'a str),
    /// All of them that own code or data, by how much.
    Code {
        /// A template's instantiations together.
        templates: bool,
        /// See above.
        limit: usize,
    },
    /// The function templates, by what folding their identical instances
    /// would save.
    Templates {
        /// Only those whose name has this (any case).
        filter: Option<&'a str>,
        /// See above.
        limit: usize,
    },
    /// Those whose layout isn't what it was in another build, and those
    /// added and removed.
    Diff {
        /// The build before.
        base: Base<'a>,
        /// See above: of the changed, the added, and the removed each.
        limit: usize,
    },
}

/// The build that another is compared with.
#[derive(Clone, Copy, Debug)]
pub struct Base<'a> {
    /// The image; or a PDB, or a file of DWARF.
    pub image: &'a Path,
    /// Its debug information, if it isn't to be found.
    pub debug: Option<&'a Path>,
}

/// One type.
#[derive(Clone, Copy, Debug)]
pub enum Which<'a> {
    /// By its name: exactly (a Rust type's in its own spelling, or as rustc
    /// spells it in a PDB, whatever the program has), or a regular
    /// expression that matches just one.
    Name(&'a str),
    /// By its reference, as [`Part::expand`] gives it.
    Reference(u64),
}

/// The answer: of the kind that was asked for.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(untagged)]
pub enum Response {
    /// To [`Question::List`].
    List(List),
    /// To [`Question::Page`].
    Page(Page),
    /// To [`Question::Layout`].
    Layout(Layout),
    /// To [`Question::LayoutDiff`].
    LayoutDiff(LayoutDiff),
    /// To [`Question::Definition`].
    Definition(Definition),
    /// To [`Question::References`].
    References(References),
    /// To [`Question::Code`].
    Code(ByCode),
    /// To [`Question::Templates`].
    Templates(Templates),
    /// To [`Question::Diff`].
    Diff(Diff),
}

/// Where a type is defined.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Definition {
    /// Its name.
    pub name: String,
    /// The source file.
    pub file: String,
    /// The line.
    pub line: u32,
}

/// Answers a question of a program's types.
///
/// # Errors
///
/// A file that can't be read, or has no debug information;
/// [`Error::Request`], for a regular expression that isn't one;
/// [`Error::NotFound`], if no type (or no one type) has the name given.
pub fn compute(session: &Session, request: &Request<'_>) -> Result<Response, Error> {
    let Request {
        image,
        debug,
        question,
    } = *request;
    // (Of the image's functions: no type is read.)
    if let Question::Templates { filter, limit } = question {
        let pdb = Mmap::open(image).is_ok_and(|data| turbonop_pdb::check(&data).is_ok());
        if pdb {
            return Err(templates::no_code());
        }
        let opened = session.open(image, debug)?;
        let program = opened.program()?;
        return templates::templates(session, &program, filter, limit).map(Response::Templates);
    }
    with_catalog(session, image, debug, |debug, all, code| {
        Ok(match question {
            Question::List { limit } => Response::List(list::list(debug, all, limit)),
            Question::Page(ref page) => {
                Response::Page(list::page(session, debug, all, code, page)?)
            }
            Question::Layout { of, owned } => {
                Response::Layout(one(session, debug, all, code, of, owned)?)
            }
            Question::Definition(name) => {
                let found = all.find(name)?;
                let (file, line) = debug.type_definition(found.ty).ok_or_else(|| {
                    Error::NotFound(format!(
                        "{}: the debug information doesn't say where it is defined",
                        found.name
                    ))
                })?;
                Response::Definition(Definition {
                    name: found.name.clone(),
                    file,
                    line,
                })
            }
            Question::References(name) => {
                Response::References(references::references(debug, all, all.find(name)?))
            }
            Question::Code { templates, limit } => Response::Code(list::by_code(
                all,
                &*code.get(session, all)?,
                templates,
                limit,
            )),
            // (Above.)
            Question::Templates { .. } => {
                return Err(Error::NotFound("no templates here".into()));
            }
            Question::Diff { base, limit } => {
                with_catalog(session, base.image, base.debug, |old_debug, old, _| {
                    let (old, new) = ((old_debug, old), (debug, all));
                    Ok(Response::Diff(diff::diff(old, new, limit)))
                })?
            }
            Question::LayoutDiff { name, base } => {
                with_catalog(session, base.image, base.debug, |old_debug, old, _| {
                    let (old, new) = ((old_debug, old), (debug, all));
                    let found = layout_diff::layout_diff(name, old, new)?;
                    Ok(Response::LayoutDiff(found))
                })?
            }
        })
    })
}

/// One type's layout, and if `owned`, what it owns.
fn one(
    session: &Session,
    debug: &DebugInfo<'_>,
    all: &Catalog,
    code: &Code<'_>,
    of: Which<'_>,
    owned: bool,
) -> Result<Layout, Error> {
    let found = match of {
        Which::Reference(ty) => debug
            .layout(TypeRef(ty))
            .ok_or_else(|| Error::NotFound(format!("type {ty} has no layout here")))?,
        Which::Name(name) => {
            let found = all.find(name)?;
            debug.layout(found.ty).unwrap_or_else(|| found.clone())
        }
    };
    let mut layout = Layout::of(debug, &found);
    // (Nothing more, for debug information without its image.)
    if owned && let Ok(owned) = code.get(session, all) {
        layout.owns = Some(owned.of(&code.classes(session, debug), all, &found));
    }
    Ok(layout)
}

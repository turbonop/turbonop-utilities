//! A function or datum in two builds: its size, its place, where it is
//! from, and what of its code or its bytes differs.

mod code;
mod data;

pub use code::{CodeDiff, LineDiff, LinesDiff, Reference, raw_name};
pub use data::{BytesDiff, DataDiff, PointerDiff};

use std::path::Path;

use serde::Serialize;
use turbonop_program::Program;
use turbonop_program_model::symbols::{Symbol, SymbolKind};

use crate::about::{self, Placement, is_code};
use crate::types::Base;
use crate::{Address, Error, Session};

/// Which symbol, of which builds.
#[derive(Clone, Copy, Debug)]
pub struct Request<'a> {
    /// The image.
    pub image: &'a Path,
    /// Its debug information, if it isn't to be found.
    pub debug: Option<&'a Path>,
    /// The symbol's name; or shorter, if just one's answers to it.
    pub name: &'a str,
    /// The build before.
    pub base: Base<'a>,
}

/// What became of the symbol.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum State {
    /// Only the new build has it.
    Added,
    /// Only the old one has it.
    Removed,
    /// Something of it differs, more than where it is or what it is from.
    Changed,
    /// Only its address, its source line, or the compiland or library it is
    /// from differs, if anything does. (Those can be named by a hash of the
    /// build, as Rust's are.)
    Same,
}

/// Something of a symbol that differs.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
#[allow(missing_docs)]
pub enum Difference {
    Name,
    Kind,
    Address,
    Size,
    Section,
    Group,
    /// (By file name: builds in two directories are the same.)
    Compiland,
    Library,
    /// The source file (by its name), or the line.
    Source,
    /// Whether it is folded into another, or which.
    Folding,
    /// Its instructions.
    Code,
    /// What its instructions refer to (they are the same).
    References,
    /// Its bytes, or where its pointers point.
    Data,
}

/// A symbol in one build.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Side {
    /// Its name.
    pub name: String,
    /// Its kind (`function`).
    pub kind: &'static str,
    /// Its address, relative to the image's start.
    pub rva: Address,
    /// Its address, as the image has it.
    pub address: Address,
    /// Its bytes in the file (a function's, with its separated blocks').
    pub file: u64,
    /// Its bytes in memory.
    pub vm: u64,
    /// Where it is, and what it is from.
    pub placement: Placement,
    /// The source line it is defined at.
    #[serde(flatten)]
    pub source: Option<SourceLine>,
    /// The one it is folded into (whose bytes it shares).
    pub folded_into: Option<String>,
    /// How many of the name the image has (a `static` in each of several
    /// objects): this is one of them.
    pub copy_count: usize,
}

/// A line of a source file.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct SourceLine {
    /// The file.
    pub source: String,
    /// The line.
    pub line: u32,
}

/// A symbol before and after.
#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct Response {
    /// Its name (the new build's, if it is in both).
    pub name: String,
    /// What became of it.
    pub state: State,
    /// What differs; empty, if it is in one build only.
    pub differences: Vec<Difference>,
    /// It in the old build.
    pub before: Option<Side>,
    /// It in the new one.
    pub after: Option<Side>,
    /// Of each build with no debug information, that it has none, and what
    /// the answer rests on instead.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub notes: Vec<String>,
    /// Why the build that lacks it does.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub absence: Option<String>,
    /// How its code compares, for a function in both.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub code: Option<CodeDiff>,
    /// How its bytes compare, for a datum in both.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub data: Option<DataDiff>,
}

/// Compares a symbol of two builds.
///
/// # Errors
///
/// An image that can't be read; [`Error::NotFound`], if neither build has
/// the symbol, or several answer to its name.
pub fn compute(session: &Session, request: &Request<'_>) -> Result<Response, Error> {
    let Request {
        image,
        debug,
        name,
        base,
    } = *request;
    let new = session.open_or_infer(image, debug)?;
    let old = session.open_or_infer(base.image, base.debug)?;
    let notes = [&new, &old]
        .into_iter()
        .flat_map(crate::session::notes)
        .collect();
    let (new, old) = (new.program()?, old.program()?);
    let (news, olds) = (new.symbols()?, old.symbols()?);
    session.check()?;
    // (Several that answer: none is guessed.)
    let look = |symbols| match about::find(symbols, name) {
        Ok(found) => Ok(Some(found)),
        Err(e) if e.count == 0 => Ok(None),
        Err(e) => Err(Error::NotFound(e.describe("function or data"))),
    };
    let after = look(news)?;
    // In the old build, the same name first: what was typed can be less.
    let same: Option<Vec<&Symbol>> = after
        .as_ref()
        .and_then(|a| about::find(olds, &a[0].name).ok())
        .filter(|b| after.as_ref().is_some_and(|a| b[0].name == a[0].name));
    let before = match same {
        Some(found) => Some(found),
        None => look(olds)?,
    };
    let found = match (before, after) {
        (None, None) => {
            return Err(Error::NotFound(format!(
                "no function or data named '{name}' in either build"
            )));
        }
        (None, Some(after)) => one(session, &new, &after, State::Added, &old),
        (Some(before), None) => one(session, &old, &before, State::Removed, &new),
        (Some(before), Some(after)) => {
            let (before, after) = pair(&old, &before, &new, &after)?;
            both(session, (&old, &before), (&new, &after))
        }
    }?;
    Ok(Response { notes, ..found })
}

/// A symbol that only `program` has, not `other`.
fn one(
    session: &Session,
    program: &Program<'_>,
    found: &[&Symbol],
    state: State,
    other: &Program<'_>,
) -> Result<Response, Error> {
    let it = side(program, &blocks_of(found, found[0]))?;
    let absence = about::explain(session, other, &it.name, 0)?.0.reason;
    let name = it.name.clone();
    let (before, after) = match state {
        State::Removed => (Some(it), None),
        _ => (None, Some(it)),
    };
    Ok(Response {
        name,
        state,
        differences: Vec::new(),
        notes: Vec::new(),
        before,
        after,
        absence: Some(absence),
        code: None,
        data: None,
    })
}

/// A symbol, its main block first, and how many others have its name.
struct Found<'s> {
    blocks: Vec<&'s Symbol>,
    copies: usize,
}

/// `main`, one of `found` (all of its name), with its separated blocks.
fn blocks_of<'s>(found: &[&'s Symbol], main: &'s Symbol) -> Found<'s> {
    let separated = |s: &&&Symbol| s.kind == SymbolKind::SeparatedBlock;
    let mut blocks = vec![main];
    if main.kind == SymbolKind::PrimaryBlock {
        let mine = |s: &&&Symbol| separated(s) && s.compiland == main.compiland;
        blocks.extend(found.iter().filter(mine).copied());
    }
    Found {
        blocks,
        copies: found.iter().filter(|s| !separated(s)).count().max(1),
    }
}

/// Which of the symbols of one name in the one build is which in the
/// other: of several, two from the same compiland.
fn pair<'o, 'n>(
    old: &Program<'_>,
    before: &[&'o Symbol],
    new: &Program<'_>,
    after: &[&'n Symbol],
) -> Result<(Found<'o>, Found<'n>), Error> {
    let main = after[0];
    let compiland = |p: &Program<'_>, s: &Symbol| -> Result<Option<String>, Error> {
        let from = about::placement(p.model()?, s.addr).compiland;
        Ok(from.map(|c| file_name(&c).to_string()))
    };
    let mut was = before[0];
    let whole = |s: &&&Symbol| s.kind != SymbolKind::SeparatedBlock && s.folded == was.folded;
    if before.iter().filter(whole).count() > 1 {
        let from = compiland(new, main)?;
        for &s in before.iter().filter(whole) {
            if compiland(old, s)? == from {
                was = s;
                break;
            }
        }
    }
    Ok((blocks_of(before, was), blocks_of(after, main)))
}

/// The name of the file at `path`, of any system's.
fn file_name(path: &str) -> &str {
    path.rsplit(['/', '\\']).next().unwrap_or(path)
}

/// A symbol as its build has it.
fn side(program: &Program<'_>, it: &Found<'_>) -> Result<Side, Error> {
    let main = it.blocks[0];
    let folded_into = if main.folded {
        let owns = |s: &&Symbol| {
            s.addr == main.addr
                && !s.folded
                && is_code(s.kind) == is_code(main.kind)
                && s.kind != SymbolKind::SeparatedBlock
        };
        program.symbols()?.iter().find(owns)
    } else {
        None
    };
    let sum = |of: fn(&Symbol) -> u64| it.blocks.iter().fold(0u64, |n, s| n.saturating_add(of(s)));
    let source = about::source_line(&program.debug, &program.files(), main.addr, program.slice);
    Ok(Side {
        name: main.name.clone(),
        kind: main.kind.label(),
        rva: Address(main.addr),
        address: Address(shown(program, main.addr)),
        file: sum(|s| s.size.file),
        vm: sum(|s| s.size.vm),
        placement: about::placement(program.model()?, main.addr),
        source: source.map(|(file, line)| SourceLine { source: file, line }),
        folded_into: folded_into.map(|s| s.name.clone()),
        copy_count: it.copies,
    })
}

/// An address as the image has it.
fn shown(program: &Program<'_>, rva: u64) -> u64 {
    use turbonop_image::ImageView as _;
    program.image.shown_address(rva)
}

/// A symbol that both builds have.
fn both(
    session: &Session,
    (old, was): (&Program<'_>, &Found<'_>),
    (new, is): (&Program<'_>, &Found<'_>),
) -> Result<Response, Error> {
    let (before, after) = (side(old, was)?, side(new, is)?);
    let in_code = [was, is].map(|f| is_code(f.blocks[0].kind));
    let code = match in_code {
        [true, true] => Some(code::compare(
            session,
            (old, &was.blocks),
            (new, &is.blocks),
        )?),
        _ => None,
    };
    let data = match in_code {
        [false, false] => Some(data::compare((old, was.blocks[0]), (new, is.blocks[0]))?),
        _ => None,
    };
    let file = |path: &Option<String>| path.as_deref().map(|p| file_name(p).to_string());
    let place = |s: &Side| {
        s.source
            .as_ref()
            .map(|l| (file_name(&l.source).to_string(), l.line))
    };
    let (p, q) = (&before.placement, &after.placement);
    let differences: Vec<Difference> = [
        (Difference::Name, before.name != after.name),
        (Difference::Kind, before.kind != after.kind),
        (Difference::Address, before.address != after.address),
        (
            Difference::Size,
            (before.file, before.vm) != (after.file, after.vm),
        ),
        (Difference::Section, p.section != q.section),
        (Difference::Group, p.group != q.group),
        (
            Difference::Compiland,
            file(&p.compiland) != file(&q.compiland),
        ),
        (Difference::Library, file(&p.library) != file(&q.library)),
        (Difference::Source, place(&before) != place(&after)),
        (Difference::Folding, before.folded_into != after.folded_into),
        (
            Difference::Code,
            code.as_ref().is_some_and(|c| !c.same_instructions),
        ),
        (
            Difference::References,
            code.as_ref().is_some_and(|c| !c.references.is_empty()),
        ),
        (
            Difference::Data,
            data.as_ref().is_some_and(|d| !d.is_same()),
        ),
    ]
    .into_iter()
    .filter_map(|(what, differs)| differs.then_some(what))
    .collect();
    let moved = |d: &Difference| {
        matches!(
            d,
            Difference::Address | Difference::Source | Difference::Compiland | Difference::Library
        )
    };
    Ok(Response {
        notes: Vec::new(),
        name: after.name.clone(),
        state: if differences.iter().all(moved) {
            State::Same
        } else {
            State::Changed
        },
        differences,
        before: Some(before),
        after: Some(after),
        absence: None,
        code,
        data,
    })
}

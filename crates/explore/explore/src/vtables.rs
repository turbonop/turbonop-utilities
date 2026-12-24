//! An image's virtual function tables, each slot named by the function it
//! points to (see [`turbonop_program::vtables`]).

use std::path::Path;

use serde::Serialize;
use turbonop_image::ImageView;

use crate::{Address, Error, Session, managed};

/// Which tables.
#[derive(Clone, Copy, Debug)]
pub struct Request<'a> {
    /// The image.
    pub image: &'a Path,
    /// Its debug information, if it isn't to be found.
    pub debug: Option<&'a Path>,
    /// Only the tables that have a name with this in it.
    pub filter: Option<&'a str>,
    /// How many to list, at most.
    pub limit: usize,
}

/// The tables.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Response {
    /// How many there are.
    pub table_count: usize,
    /// Each, as many as were asked for.
    pub tables: Vec<Table>,
    /// That no debug information was found, what the answer rests on
    /// instead, and which tables there may be besides, if so.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub notes: Vec<String>,
}

/// A virtual function table.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Table {
    /// Its symbol's name.
    pub name: String,
    /// Other names of the same table (tables folded into it).
    pub aliases: Vec<String>,
    /// The class whose table it is.
    pub class: String,
    /// For a class with more than one table: the base this one is for. For
    /// a Rust type: the trait, if its name says.
    #[serde(rename = "for")]
    pub for_base: Option<String>,
    /// Its address, relative to the image's start.
    pub rva: Address,
    /// Its address, at the image's preferred base.
    pub address: Address,
    /// The section it is in.
    pub section: String,
    /// Whether its length is the debug information's (else inferred: at
    /// most that).
    pub sized: bool,
    /// Whether it was found, and named, by its RTTI (no symbol names it).
    pub by_rtti: bool,
    /// What a Rust trait object's table says of the object.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub instance: Option<Object>,
    /// Its slots, in order.
    pub slots: Vec<Slot>,
}

/// What the table of a Rust trait object says of the object.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
pub struct Object {
    /// Its size.
    pub size: u64,
    /// Its alignment.
    pub align: u64,
    /// Whether there is anything to drop (which the first slot then does).
    pub drops: bool,
}

/// One slot of a table.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Slot {
    /// Which it is, from 0.
    pub index: usize,
    /// From the start of the table.
    pub offset: u64,
    /// The address it holds, at the image's preferred base; none for an
    /// import, whose address the loader finds, and (with no names) for a
    /// method that a Rust object can't have.
    pub target: Option<Address>,
    /// The one name the slot certainly has, if the image says.
    pub name: Option<String>,
    /// The names of what is there: of the table's own class first (`own`
    /// of them), then the rest.
    pub names: Vec<String>,
    /// How many of `names` are of the table's class.
    pub own_count: usize,
}

/// What isn't known of an image with no debug information.
const UNNAMED: &str = "without debug information, a class's table is known only by its symbol or its type information (RTTI): there may be others";

/// Finds an image's tables.
///
/// # Errors
///
/// An image that can't be read.
pub fn compute(session: &Session, request: &Request<'_>) -> Result<Response, Error> {
    let opened = session.open_or_infer(request.image, request.debug)?;
    let program = opened.program()?;
    session.check()?;
    let mut tables = program.vtables()?;
    if let Some(text) = request.filter {
        let has = |name: &String| crate::has_text(name, text);
        tables.retain(|t| has(&t.name) || t.aliases.iter().any(has));
    }
    let shown = |rva: u64| Address(program.image.shown_address(rva));
    let slot = |(index, s): (usize, turbonop_program::vtables::Slot)| Slot {
        index,
        offset: s.offset,
        target: (s.target != 0).then(|| shown(s.target)),
        name: s.name().map(str::to_string),
        names: s.names,
        own_count: s.own,
    };
    let table_count = tables.len();
    let tables = tables
        .into_iter()
        .take(request.limit)
        .map(|t| Table {
            rva: Address(t.rva),
            address: shown(t.rva),
            name: t.name,
            aliases: t.aliases,
            class: t.class,
            for_base: t.for_base,
            section: t.section,
            sized: t.sized,
            by_rtti: t.by_rtti,
            instance: t.object.map(|o| Object {
                size: o.size,
                align: o.align,
                drops: o.drops,
            }),
            slots: t.slots.into_iter().enumerate().map(slot).collect(),
        })
        .collect();
    let mut notes = managed::with(crate::session::notes(&opened), &program, managed::VTABLES);
    notes.extend(program.debug.is_none().then(|| UNNAMED.to_string()));
    Ok(Response {
        table_count,
        tables,
        notes,
    })
}

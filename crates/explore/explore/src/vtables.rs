//! An image's virtual function tables, each slot named by the function it
//! points to (see [`turbonop_program::vtables`]).

use std::collections::BTreeMap;
use std::path::Path;
use std::sync::Arc;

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
    /// The functions in their slots that have several names: a linker
    /// folded identical ones into one. Each once, by address, however many
    /// slots hold it.
    pub functions: Vec<Function>,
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
    /// Whether it was found only by its use, code storing its address, as a
    /// constructor does, or data holding it: likely a table, of a class nothing names. (Left out
    /// if it wasn't.)
    #[serde(skip_serializing_if = "crate::is_false")]
    pub by_use: bool,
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

/// A function with several names.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Function {
    /// Its address, at the image's preferred base.
    pub address: Address,
    /// Its names.
    pub names: Vec<String>,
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
    /// place left null: a method that a Rust object can't have, or an
    /// abstract class's destructor.
    pub target: Option<Address>,
    /// The one name the slot certainly has, if the image says.
    pub name: Option<String>,
    /// The names of what is there that are of the table's class: more than
    /// one, and it is one of them.
    pub own_names: Vec<String>,
    /// How many names what is there has. With more than one, they are
    /// [`Response::functions`]'s, by `target`.
    pub name_count: usize,
    /// Whether it is another file's function, which this one, an object,
    /// doesn't define. (Left out if it isn't.)
    #[serde(skip_serializing_if = "crate::is_false")]
    pub undefined: bool,
}

/// What isn't known of an image with no debug information.
const CPP_UNNAMED: &str = "without debug information, only .NET's own types' tables are known: not those of its runtime's C++ classes";
const UNNAMED: &str = "without debug information, a class's table is known only by its symbol, its type information (RTTI), or the code and data that hold its address (likely a table, and unnamed): there may be others";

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
    let mut functions: BTreeMap<u64, Arc<[String]>> = BTreeMap::new();
    let object = program.image.placement().is_some();
    let mut slot = |(index, s): (usize, turbonop_program::vtables::Slot)| {
        if s.names.len() > 1 {
            functions.entry(s.target).or_insert_with(|| s.names.clone());
        }
        Slot {
            index,
            offset: s.offset,
            target: (s.target != 0).then(|| shown(s.target)),
            name: s.name().map(str::to_string),
            own_names: s.own.to_vec(),
            name_count: s.names.len(),
            undefined: object && s.target == 0 && !s.names.is_empty(),
        }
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
            by_use: t.by_use,
            instance: t.object.map(|o| Object {
                size: o.size,
                align: o.align,
                drops: o.drops,
            }),
            slots: t.slots.into_iter().enumerate().map(&mut slot).collect(),
        })
        .collect();
    let functions = functions
        .into_iter()
        .map(|(target, names)| Function {
            address: shown(target),
            names: names.to_vec(),
        })
        .collect();
    let mut notes = managed::with(crate::session::notes(&opened), &program, managed::VTABLES);
    let is_dotnet = program.debug.native_aot().is_some();
    notes.extend(program.debug.is_none().then(|| match is_dotnet {
        true => CPP_UNNAMED.to_string(),
        false => UNNAMED.to_string(),
    }));
    Ok(Response {
        table_count,
        tables,
        functions,
        notes,
    })
}

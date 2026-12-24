//! A datum of an image: its bytes and, from its debug information, its
//! value read as its type.

use std::path::Path;

use serde::{Serialize, Serializer};
use turbonop_debuginfo::value::{self, ValueKind};
use turbonop_program::data::AddressNames;

use crate::{Address, Error, Session};

/// How much of a datum is read, unless asked otherwise.
pub const DEFAULT_MOST_BYTES: u64 = 1 << 20;

/// How many elements of an array are read, unless asked otherwise.
pub const DEFAULT_ELEMENTS: usize = 256;

/// Which datum, and how much of it.
#[derive(Clone, Copy, Debug)]
pub struct Request<'a> {
    /// The image.
    pub image: &'a Path,
    /// Its debug information, if it isn't to be found.
    pub debug: Option<&'a Path>,
    /// The datum's name.
    pub name: &'a str,
    /// The most bytes of it to read.
    pub most_bytes: u64,
    /// The most elements of each array to give: `None` for all.
    pub elements: Option<usize>,
}

/// A datum.
#[derive(Clone, Debug, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Response {
    /// Its symbol's name.
    pub name: String,
    /// Its symbol's kind.
    pub kind: String,
    /// Its address, relative to the image's start.
    pub rva: Address,
    /// Its address, at the image's preferred base.
    pub address: Address,
    /// The section it is in.
    pub section: String,
    /// Its size.
    pub vm: u64,
    /// Its bytes in the file (the rest are zeros when loaded).
    pub file: u64,
    /// How many of its bytes were read.
    pub read: u64,
    /// Those bytes.
    #[serde(serialize_with = "hexadecimal")]
    pub bytes: Vec<u8>,
    /// The slots in it the loader writes addresses into.
    pub pointers: Vec<Pointer>,
    /// Its value as its type, if the debug information gives one.
    pub decoded: Option<Value>,
    /// That no debug information was found, and what the answer rests on
    /// instead, if so.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub notes: Vec<String>,
}

/// A slot the loader writes an address into.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Pointer {
    /// From the start of the datum.
    pub offset: u64,
    /// Its size.
    pub size: u64,
    /// The address.
    pub target: Address,
    /// The symbol there.
    pub name: Option<String>,
}

/// A value: its place in the datum, its type, and what it holds.
#[derive(Clone, Debug, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Value {
    /// A member's name, an element's index (`[3]`), a base's type; empty
    /// for the datum itself.
    pub name: String,
    /// Its type's name.
    #[serde(rename = "type")]
    pub type_name: String,
    /// What it is.
    #[serde(serialize_with = "kind")]
    pub kind: ValueKind,
    /// From the start of the datum.
    pub offset: u64,
    /// Its size.
    pub size: u64,
    /// What it holds, as text (empty for a structure).
    pub text: String,
    /// A bitfield's first bit and its length.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub bits: Option<(u8, u8)>,
    /// The symbol a pointer points into, and how far.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub target: Option<String>,
    /// Its parts: members, elements, and bases.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub children: Vec<Value>,
    /// How many more parts it has.
    #[serde(skip_serializing_if = "is_zero")]
    pub elided: u64,
}

#[allow(
    clippy::trivially_copy_pass_by_ref,
    reason = "serde passes it so; on 64-bit targets it is no lint"
)]
fn is_zero(n: &u64) -> bool {
    *n == 0
}

#[allow(
    clippy::trivially_copy_pass_by_ref,
    reason = "serde passes it so; on 64-bit targets it is no lint"
)]
fn kind<S: Serializer>(kind: &ValueKind, serializer: S) -> Result<S::Ok, S::Error> {
    serializer.serialize_str(kind.label())
}

fn hexadecimal<S: Serializer>(bytes: &[u8], serializer: S) -> Result<S::Ok, S::Error> {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let digit = |d: u8| char::from(DIGITS[usize::from(d)]);
    let text: String = bytes
        .iter()
        .flat_map(|b| [digit(b >> 4), digit(b & 15)])
        .collect();
    serializer.serialize_str(&text)
}

/// Reads a datum.
///
/// # Errors
///
/// An image that can't be read; no datum (or
/// no one datum) of the name.
pub fn compute(session: &Session, request: &Request<'_>) -> Result<Response, Error> {
    let opened = session.open_or_infer(request.image, request.debug)?;
    let program = opened.program()?;
    let d = program.datum(request.name, request.most_bytes, request.elements)?;
    session.check()?;
    let names = program.address_names()?;
    Ok(Response {
        kind: format!("{:?}", d.kind).to_lowercase(),
        name: d.name,
        rva: Address(d.rva),
        address: Address(d.address),
        section: d.section,
        vm: d.size,
        file: d.file_size,
        read: d.bytes.len() as u64,
        bytes: d.bytes,
        pointers: d
            .pointers
            .into_iter()
            .map(|p| Pointer {
                offset: p.offset,
                size: p.size,
                target: Address(p.target),
                name: p.name,
            })
            .collect(),
        decoded: d.value.map(|v| named(v, &names)),
        notes: crate::session::notes(&opened),
    })
}

/// `v`, with the names of what its pointers point into.
fn named(v: value::Value, names: &AddressNames) -> Value {
    Value {
        name: v.name,
        type_name: v.type_name,
        kind: v.kind,
        offset: v.offset,
        size: v.size,
        text: v.text,
        bits: v.bits,
        target: v.pointer.and_then(|p| names.name(p)),
        children: v.children.into_iter().map(|c| named(c, names)).collect(),
        elided: v.elided,
    }
}

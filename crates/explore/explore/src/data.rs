//! A datum of an image: its bytes and, from its debug information, its
//! value read as its type; or what is at an address, whether or not
//! anything names it: its bytes, the text and the addresses in them, and
//! what refers to it.

use std::path::Path;

use serde::{Serialize, Serializer};
use turbonop_debuginfo::value::{self, ValueKind};
use turbonop_program::Program;
use turbonop_program::data::{self as program_data, AddressNames};

use crate::references::Reference;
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
    /// The datum's name, or an address: hexadecimal, after `0x` or
    /// beginning with a digit.
    pub name: &'a str,
    /// The most bytes of it to read (`None`: [`DEFAULT_MOST_BYTES`], or, of
    /// what nothing names, [`program_data::DEFAULT_MOST_UNNAMED`]).
    pub most_bytes: Option<u64>,
    /// The most elements of each array to give: `None` for all.
    pub elements: Option<usize>,
}

/// A datum.
#[derive(Clone, Debug, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Response {
    /// Its symbol's name; or, if it has none, where it is, in brackets.
    pub name: String,
    /// Its symbol's kind (`unnamed`, if it has none).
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
    /// The slots in it the loader writes addresses into; or, in an image
    /// with none, the words in it that are addresses in the image.
    pub pointers: Vec<Pointer>,
    /// Its value as its type, if the debug information gives one.
    pub decoded: Option<Value>,
    /// Its definition, if it is a variable of LLVM bitcode: its bytes are its
    /// value's records.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ir: Option<String>,
    /// If it has no type, the text found in its bytes.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub strings: Vec<Text>,
    /// If it was asked for by an address, that.
    #[serde(flatten)]
    pub at: Option<At>,
    /// That no debug information was found, and what the answer rests on
    /// instead, if so.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub notes: Vec<String>,
}

/// The address a datum was asked for by.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct At {
    /// How far into the datum it is.
    pub offset: u64,
    /// What refers to the datum: if nothing names it, to the text or the
    /// word at the address.
    pub referrers: Vec<Reference>,
    /// Why what refers to it can't be known, if it can't.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub referrers_unknown: Option<String>,
}

/// Text recognized in bytes no type describes.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Text {
    /// From the start of the datum.
    pub offset: u64,
    /// Its bytes, with its terminator, if it has one.
    pub size: u64,
    /// How it is stored (`utf-8`, `utf-16`).
    pub encoding: &'static str,
    /// It.
    pub text: String,
}

/// A slot that holds an address.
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
    /// The text there, if nothing names it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub text: Option<String>,
    /// Whether nothing records that it is one: its bytes are an address in
    /// the image, in an image that doesn't say where its addresses are.
    #[serde(skip_serializing_if = "is_false")]
    pub likely: bool,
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
    pub target_name: Option<String>,
    /// Its parts: members, elements, and bases.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub children: Vec<Value>,
    /// How many more parts it has.
    #[serde(skip_serializing_if = "is_zero")]
    pub elided: u64,
}

#[allow(clippy::trivially_copy_pass_by_ref, reason = "serde passes it so")]
fn is_false(b: &bool) -> bool {
    !*b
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
/// An image that can't be read; no datum (or no one datum) of the name, or
/// nothing at the address.
pub fn compute(session: &Session, request: &Request<'_>) -> Result<Response, Error> {
    let opened = session.open_or_infer(request.image, request.debug)?;
    let program = opened.program()?;
    let most = request.most_bytes.unwrap_or(DEFAULT_MOST_BYTES);
    let (d, at) = match program_data::address_of(request.name) {
        None => (program.datum(request.name, most, request.elements)?, None),
        Some(address) => {
            let most = request.most_bytes;
            let d = program.datum_at(address, most, DEFAULT_MOST_BYTES, request.elements)?;
            session.check()?;
            let at = referred_to(&program, &d)?;
            (d, Some(at))
        }
    };
    session.check()?;
    let names = program.address_names()?;
    Ok(Response {
        kind: match d.kind {
            Some(kind) => format!("{kind:?}").to_lowercase(),
            None => "unnamed".to_string(),
        },
        at,
        ir: program
            .debug
            .bitcode()
            .and_then(|info| crate::disasm::bitcode::definition(info, d.rva)),
        strings: d
            .text
            .into_iter()
            .map(|t| Text {
                offset: t.offset as u64,
                size: t.size as u64,
                encoding: t.encoding.name(),
                text: t.text,
            })
            .collect(),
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
                text: p.text,
                likely: p.likely,
            })
            .collect(),
        decoded: d.value.map(|v| named(v, &names)),
        notes: crate::session::notes(&opened),
    })
}

/// What refers to `d`, which was asked for by an address.
fn referred_to(program: &Program<'_>, d: &program_data::Datum) -> Result<At, Error> {
    let offset = d.into.unwrap_or(0);
    let (referrers, referrers_unknown) = match program.references_to(d) {
        Ok((x, all)) => (crate::references::named(&x, &all), None),
        Err(turbonop_program::Error::References { why, .. }) => (Vec::new(), Some(why.to_string())),
        Err(why) => return Err(why.into()),
    };
    Ok(At {
        offset,
        referrers,
        referrers_unknown,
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
        target_name: v.pointer.and_then(|p| names.name(p)),
        children: v.children.into_iter().map(|c| named(c, names)).collect(),
        elided: v.elided,
    }
}

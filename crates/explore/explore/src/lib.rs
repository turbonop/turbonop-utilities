//! What can be asked of a program (PE, ELF, Mach-O, WebAssembly), and the
//! answers: for each question a module, with a `Request`, a `Response`, and
//! `compute`, which answers one with the other in a [`Session`].
//!
//! ```no_run
//! use turbonop_explore::{Session, symbols};
//!
//! let request = symbols::Request {
//!     query: Some("kind=function sort by file desc limit 20"),
//!     ..symbols::Request::of("app.exe".as_ref())
//! };
//! let response = symbols::compute(&Session::default(), &request)?;
//! println!("{} functions", response.match_count);
//! # Ok::<(), turbonop_explore::Error>(())
//! ```
//!
//! A response is data: how it looks is its caller's. It serializes (its
//! members in camel case; addresses as hexadecimal text, sizes as numbers),
//! and [`Answer`] says which version of these forms it has.

#![warn(missing_docs)]

#[cfg(test)]
use turbonop_global_alloc as _;

pub mod about;
pub mod annotations;
pub mod at;
pub mod batch;
mod bodiless;
pub mod budget;
pub mod contents;
pub mod data;
pub mod deps;
pub mod diff;
pub mod disasm;
mod error;
pub mod export;
pub mod files;
pub mod findings;
pub mod futures;
pub mod generics;
pub mod info;
pub mod init;
pub mod inlines;
pub mod linkerlog;
mod managed;
pub mod panics;
pub mod part;
pub mod recommend;
pub mod references;
pub mod relocations;
pub mod resources;
mod rust;
pub mod security;
mod session;
pub mod signature;
pub mod size;
mod source_link;
pub mod sourcefiles;
pub mod symbol_diff;
pub mod symbolize;
pub mod symbols;
pub mod types;
pub mod vtables;
pub mod workbook;

pub use error::Error;
pub use session::{Canceller, Session};

use serde::Serialize;

/// The version of the responses' serialized forms: one more when a member
/// goes, or means something else. (New members don't change it.)
pub const SCHEMA_VERSION: u32 = 1;

/// A response, as it is serialized for another program: with the version
/// of its form.
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Answer<T> {
    /// [`SCHEMA_VERSION`].
    pub schema_version: u32,
    /// The response, its members beside the version.
    #[serde(flatten)]
    pub response: T,
}

impl<T> Answer<T> {
    /// `response`, of this version.
    pub fn new(response: T) -> Self {
        Self {
            schema_version: SCHEMA_VERSION,
            response,
        }
    }
}

/// An address, which serializes as hexadecimal text (`0x140001000`): a
/// reader of JSON may hold numbers as floating point, which has no room for
/// all of 64 bits.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Address(pub u64);

impl std::fmt::Display for Address {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{:#x}", self.0)
    }
}

impl Serialize for Address {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(self)
    }
}

/// One of a few things' names, which serializes as one word (`tail-padding`,
/// where text says `tail padding`).
fn word<S: serde::Serializer>(name: &&'static str, serializer: S) -> Result<S::Ok, S::Error> {
    serializer.serialize_str(&name.replace(' ', "-"))
}

/// Whether a field that is only said if it is so is left out.
#[allow(clippy::trivially_copy_pass_by_ref)] // (as serde calls it)
fn is_false(b: &bool) -> bool {
    !b
}

/// Whether `name` has `text`, in any case: what every `--filter` is.
fn has_text(name: &str, text: &str) -> bool {
    if name.is_ascii() && text.is_ascii() {
        let (name, text) = (name.as_bytes(), text.as_bytes());
        return text.is_empty() || (name.windows(text.len())).any(|w| w.eq_ignore_ascii_case(text));
    }
    name.to_lowercase().contains(&text.to_lowercase())
}

/// A format, as every answer names it.
fn format_word(format: turbonop_image::Format) -> &'static str {
    use turbonop_image::Format;
    match format {
        Format::Pe | Format::Coff => "pe",
        Format::Elf => "elf",
        Format::MachO => "macho",
        Format::Wasm => "wasm",
        Format::Bytecode(kind) => kind.word(),
        Format::Bitcode => "llvm-bitcode",
    }
}

/// A likeness held in thousandths, as every answer has them: from 0 to 1.
#[allow(clippy::trivially_copy_pass_by_ref)] // (as serde calls it)
fn thousandths<S: serde::Serializer>(share: &u16, serializer: S) -> Result<S::Ok, S::Error> {
    serializer.serialize_f64(f64::from(*share) / 1000.0)
}

/// [`thousandths`], of one that may not be known.
#[allow(clippy::ref_option, clippy::trivially_copy_pass_by_ref)] // (as serde calls it)
fn thousandths_if_known<S: serde::Serializer>(
    share: &Option<u16>,
    serializer: S,
) -> Result<S::Ok, S::Error> {
    match share {
        Some(share) => thousandths(share, serializer),
        None => serializer.serialize_none(),
    }
}

impl<'de> serde::Deserialize<'de> for Address {
    fn deserialize<D: serde::Deserializer<'de>>(from: D) -> Result<Self, D::Error> {
        let text = std::borrow::Cow::<str>::deserialize(from)?;
        text.strip_prefix("0x")
            .and_then(|digits| u64::from_str_radix(digits, 16).ok())
            .map(Address)
            .ok_or_else(|| serde::de::Error::custom(format!("'{text}' is no address")))
    }
}

/// The one of `names` that `name` names: exactly, or by a regular
/// expression that matches just one. (`what` they are, for the error.)
fn pick<'a>(
    names: impl Iterator<Item = &'a str> + Clone,
    name: &str,
    what: &str,
) -> Result<&'a str, Error> {
    if let Some(n) = names.clone().find(|n| *n == name) {
        return Ok(n);
    }
    let re = regex::Regex::new(name).map_err(|e| {
        Error::NotFound(format!(
            "no {what} '{name}', and not a regular expression: {e}"
        ))
    })?;
    let mut found: Vec<&str> = names.filter(|n| re.is_match(n)).collect();
    found.sort_unstable();
    found.dedup();
    match found.as_slice() {
        [one] => Ok(one),
        [] => Err(Error::NotFound(format!("no {what} '{name}'"))),
        many => Err(Error::NotFound(format!(
            "'{name}' matches {} {what}s ({}{}); give one exactly",
            many.len(),
            many.iter().take(5).copied().collect::<Vec<_>>().join(", "),
            if many.len() > 5 { ", ..." } else { "" }
        ))),
    }
}

#[cfg(test)]
mod tests;

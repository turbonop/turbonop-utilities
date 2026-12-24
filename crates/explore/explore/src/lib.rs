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
//! println!("{} functions", response.matched);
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
pub mod budget;
pub mod data;
pub mod deps;
pub mod disasm;
mod error;
pub mod export;
pub mod findings;
pub mod futures;
pub mod generics;
pub mod init;
pub mod inlines;
pub mod linkerlog;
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
pub mod sourcefiles;
pub mod symbol_diff;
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

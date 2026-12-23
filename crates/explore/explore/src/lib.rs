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

pub mod at;
pub mod data;
mod error;
pub mod futures;
pub mod generics;
pub mod panics;
mod rust;
mod session;
pub mod symbols;
pub mod vtables;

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

#[cfg(test)]
mod tests;

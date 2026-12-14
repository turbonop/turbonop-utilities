//! The back end where there is none.

use std::path::Path;

use crate::{Error, Events, Generated, IlObject, Lists};

/// The back end (not on this platform: there is never one).
pub enum Backend {}

impl Backend {
    /// Not available here.
    pub fn load(_: &Path, _: &[&str], _: Events) -> Result<Backend, Error> {
        Err(Error::Unavailable)
    }

    /// Never called.
    pub fn open(&mut self, _: &Path, _: u32, _: u32, _: bool) -> Result<IlObject, Error> {
        match *self {}
    }

    /// Never called.
    pub fn generate(&mut self, _: &[&str], _: &Lists) -> Result<Generated, Error> {
        match *self {}
    }
}

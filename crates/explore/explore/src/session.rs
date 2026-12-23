//! What questions are asked in.

use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use turbonop_macho::SliceChoice;
use turbonop_program::Opened;

use crate::Error;

/// What questions are asked in: which image of a universal file is meant,
/// and whether the answer is still wanted.
///
/// What is built from a program is kept between questions if
/// [`turbonop_program::cache::keep_in_memory`] says so, for every session
/// of the process; no file is held open between them.
#[derive(Clone, Debug, Default)]
pub struct Session {
    slice: SliceChoice,
    cancelled: Arc<AtomicBool>,
}

impl Session {
    /// One that reads the image `slice` chooses of a universal file.
    pub fn new(slice: SliceChoice) -> Self {
        Self {
            slice,
            cancelled: Arc::default(),
        }
    }

    /// The image of a universal file it reads.
    pub fn slice(&self) -> SliceChoice {
        self.slice
    }

    /// What cancels it, from another thread.
    pub fn canceller(&self) -> Canceller {
        Canceller(Arc::clone(&self.cancelled))
    }

    /// Whether the answer is still wanted.
    ///
    /// # Errors
    ///
    /// [`Error::Cancelled`], if it isn't.
    pub fn check(&self) -> Result<(), Error> {
        if self.cancelled.load(Ordering::Relaxed) {
            return Err(Error::Cancelled);
        }
        Ok(())
    }

    /// The image at `path`, with its debug information (`debug`, or what
    /// is found for it).
    pub(crate) fn open(&self, path: &Path, debug: Option<&Path>) -> Result<Opened, Error> {
        self.check()?;
        Ok(Opened::open_with(path, debug, self.slice)?)
    }

    /// [`Session::open`], or, without debug information, the image with
    /// its symbol table alone.
    pub(crate) fn open_or_bare(&self, path: &Path, debug: Option<&Path>) -> Result<Opened, Error> {
        self.check()?;
        Ok(Opened::open_or_bare(path, debug, self.slice)?)
    }
}

/// Cancels a [`Session`]: its question ends at the next step of its work
/// with [`Error::Cancelled`].
#[derive(Clone, Debug)]
pub struct Canceller(Arc<AtomicBool>);

impl Canceller {
    /// Says that the answer isn't wanted.
    pub fn cancel(&self) {
        self.0.store(true, Ordering::Relaxed);
    }
}

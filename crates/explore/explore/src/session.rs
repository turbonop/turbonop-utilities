//! What questions are asked in.

use std::path::{Path, PathBuf};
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
    archives: Arc<[PathBuf]>,
    cancelled: Arc<AtomicBool>,
}

impl Session {
    /// One that reads the image `slice` chooses of a universal file.
    pub fn new(slice: SliceChoice) -> Self {
        Self {
            slice,
            archives: Arc::default(),
            cancelled: Arc::default(),
        }
    }

    /// This one, whose answer isn't wanted once `flag` is set.
    #[must_use]
    pub fn cancelled_by(self, flag: Arc<AtomicBool>) -> Self {
        Self {
            cancelled: flag,
            ..self
        }
    }

    /// This one, in which every image is compared with the static libraries
    /// at `archives`, for the libraries its objects came from that nothing
    /// else says (see [`Opened::with_archives`]).
    #[must_use]
    pub fn with_archives(self, archives: Vec<PathBuf>) -> Self {
        Self {
            archives: archives.into(),
            ..self
        }
    }

    /// The static libraries its images are compared with.
    pub fn archives(&self) -> &[PathBuf] {
        &self.archives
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
        Ok(Opened::open_with(path, debug, self.slice)?.with_archives(&self.archives)?)
    }

    /// [`Session::open`], but without debug information, what the image
    /// itself shows (see [`note`]).
    pub(crate) fn open_or_infer(&self, path: &Path, debug: Option<&Path>) -> Result<Opened, Error> {
        self.check()?;
        Ok(Opened::open_or_infer(path, debug, self.slice)?.with_archives(&self.archives)?)
    }
}

/// What is to be said of an answer about `opened`: that there was no debug
/// information, if there was none.
pub(crate) fn notes(opened: &Opened) -> Vec<String> {
    opened
        .missing_debug()
        .map(|e| turbonop_program::inferred_note(opened.path(), e.refused().as_deref()))
        .into_iter()
        .chain(opened.named_by_runtime())
        .chain(opened.unread())
        .collect()
}

/// [`notes`], of an answer that gives sizes.
pub(crate) fn notes_of_sizes(opened: &Opened) -> Vec<String> {
    let mut all = notes(opened);
    all.extend(opened.sizes_note());
    all
}

/// What is to be said of an answer that found nothing, in debug information
/// that doesn't record `what` (`recorded`).
pub(crate) fn unrecorded(opened: &Opened, recorded: bool, what: &str) -> Vec<String> {
    let note = || {
        format!(
            "The debug information ({}) records no {what}: the program's, if any, aren't known.",
            opened.debug_path().display()
        )
    };
    (!recorded).then(note).into_iter().collect()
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

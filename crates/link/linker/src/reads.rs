//! The files a link reads, noted for a repro case, and where its type
//! servers are.

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError};

use crate::paths::full_path;

/// A file the link read, as a repro case needs to know it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Read {
    /// One of the command line's inputs (an object, a library, a `.res`),
    /// where it was opened: as named, or found in a library directory.
    Input {
        /// Its path, as opened.
        path: PathBuf,
    },
    /// The library a `/WHOLEARCHIVE:given` names that no input is (added
    /// after the inputs).
    WholeArchive {
        /// As the option names it.
        given: String,
        /// Where it was found.
        path: PathBuf,
    },
    /// A default library (`/DEFAULTLIB:given`, or an object's directive),
    /// found where libraries are searched for.
    DefaultLib {
        /// As named.
        given: String,
        /// Where it was found.
        path: PathBuf,
    },
    /// A type server (a `/Zi` object's PDB), where it was found.
    TypeServer {
        /// Its path, as opened.
        path: PathBuf,
    },
}

/// The files a link read, in order, noted as it reads them (shared by the
/// link's threads; a configuration's clones note into the same list).
#[derive(Clone, Debug, Default)]
pub struct Reads(Arc<Mutex<Vec<Read>>>);

impl Reads {
    /// Notes `read`.
    pub fn note(&self, read: Read) {
        self.0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(read);
    }

    /// What was noted, in order.
    pub fn all(&self) -> Vec<Read> {
        self.0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }
}

/// How type servers are looked for: `/PDBMAP`'s maps, and where to note
/// those read (a repro case's).
#[derive(Clone, Copy, Debug, Default)]
pub struct ServerLookup<'a> {
    /// `/PDBMAP:from=to`s.
    pub maps: &'a [(String, PathBuf)],
    /// Where to note each type server read, if anywhere.
    pub reads: Option<&'a Reads>,
    /// The PDB the link writes: a type server may be beside it.
    pub pdb: Option<&'a Path>,
}

impl ServerLookup<'_> {
    /// Where to read a type server that would be at `path`: the `to` of
    /// the first `/PDBMAP` whose `from` is `path` (as named or made full;
    /// letters' case and `/` or `\` aside), else `path`.
    pub fn mapped(&self, path: PathBuf) -> PathBuf {
        if self.maps.is_empty() {
            return path;
        }
        let named = key(&path.to_string_lossy());
        let full = key(&full_path(&path));
        self.maps
            .iter()
            .find(|(from, _)| {
                let from = key(from);
                from == named || from == full
            })
            .map_or(path, |(_, to)| to.clone())
    }
}

/// A path's text compared as Windows compares names: lower case, `\`.
pub(crate) fn key(path: &str) -> String {
    path.replace('/', "\\").to_lowercase()
}

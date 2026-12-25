//! What an image's exports recommend, judged by what those that load it
//! import.

use std::path::{Path, PathBuf};

use turbonop_advice::exports::{self, Imports};
use turbonop_clr::CliImage;
use turbonop_image::{AnyImage, ImageView};
use turbonop_references::trimming::Users;

use super::gather::Gathered;
use crate::{Error, Session};

/// The files given, or found in the directories given, that may load the
/// image.
#[derive(Default)]
pub(super) struct Files {
    found: Vec<PathBuf>,
    /// Whether there are more than were looked at.
    pub(super) cut: bool,
}

/// The most files searched for importers.
const MAX_FILES: usize = 1 << 20;

/// The most levels of subdirectories searched (a link among them may lead
/// back up).
const MAX_DEPTH: u32 = 8;

impl Files {
    /// Those at `paths`: files, and directories searched with their
    /// subdirectories.
    ///
    /// # Errors
    ///
    /// If one of `paths` can't be read: without it, what it imports would
    /// be said to be imported by nothing.
    pub(super) fn at(session: &Session, paths: &[PathBuf]) -> Result<Self, Error> {
        let mut files = Files::default();
        for path in paths {
            session.check()?;
            std::fs::metadata(path).map_err(turbonop_program::Error::io(path))?;
            files.gather(path, 0);
        }
        Ok(files)
    }

    /// Adds the files at `path`: it, or those in it and its subdirectories.
    fn gather(&mut self, path: &Path, depth: u32) {
        if self.found.len() >= MAX_FILES {
            self.cut = true;
            return;
        }
        match std::fs::metadata(path) {
            Ok(m) if m.is_dir() => {
                if depth >= MAX_DEPTH {
                    self.cut = true;
                    return;
                }
                let Ok(dir) = std::fs::read_dir(path) else {
                    return;
                };
                let mut entries: Vec<PathBuf> =
                    dir.filter_map(Result::ok).map(|e| e.path()).collect();
                entries.sort();
                for e in entries {
                    self.gather(&e, depth + 1);
                }
            }
            Ok(m) if m.is_file() => self.found.push(path.to_path_buf()),
            _ => {}
        }
    }

    /// What they name of the .NET assembly called `name`, read in parallel.
    pub(super) fn users_of(&self, name: &str) -> Users {
        let found = turbonop_par::map(&self.found, 1, |path| {
            let mut own = Users::default();
            if let Ok(data) = turbonop_member::open(path)
                && let Ok(Some(image)) = CliImage::parse_bytes(&data)
            {
                own.add(&image, name);
            }
            own
        });
        let mut all = Users::default();
        for own in found {
            all.join(own);
        }
        all
    }

    /// What they import of the image named `name`, which exports `exports`,
    /// read in parallel.
    fn imports_of(&self, exports: &exports::Exports<'_>, name: Option<&[u8]>) -> Imports {
        let threads = std::thread::available_parallelism()
            .map_or(1, std::num::NonZero::get)
            .min(self.found.len().max(1));
        let chunk = self.found.len().div_ceil(threads).max(1);
        let found: Vec<Vec<Vec<u8>>> = std::thread::scope(|scope| {
            let handles: Vec<_> = self
                .found
                .chunks(chunk)
                .map(|part| {
                    scope.spawn(move || {
                        part.iter()
                            .filter_map(|p| {
                                exports::imports_from(
                                    &turbonop_member::open(p).ok()?,
                                    exports,
                                    name,
                                )
                            })
                            .collect::<Vec<_>>()
                    })
                })
                .collect();
            handles
                .into_iter()
                .flat_map(|h| h.join().unwrap_or_default())
                .collect()
        });
        Imports {
            importers: found.len(),
            names: found.into_iter().flatten().collect(),
        }
    }
}

/// Adds what an image's exports recommend ([`turbonop_advice::exports`]),
/// judged by what `importers` import of it, if any are given.
pub(super) fn with_exports(
    gathered: &mut Gathered,
    image: &AnyImage<'_>,
    path: &Path,
    importers: Option<&Files>,
) {
    let Some(ex) = exports::exports(image) else {
        return;
    };
    let file_name = path.file_name().map(|n| n.as_encoded_bytes().to_vec());
    let name = ex.name.map(<[u8]>::to_vec).or(file_name);
    let imports = importers.map(|files| files.imports_of(&ex, name.as_deref()));
    let c_prefix = image.symbol_prefix();
    // (By whichever scheme mangled it; a Mach-O C name without its `_`.)
    let demangle = |n: &[u8]| -> String {
        turbonop_demangle::Demangler::new().source_name(
            &String::from_utf8_lossy(n),
            turbonop_demangle::msvc::flags::NO_PTR64,
            c_prefix,
        )
    };
    gathered.add(exports::recommend(&ex, imports.as_ref(), &demangle));
    gathered.importers = imports.map(|i| i.importers);
}

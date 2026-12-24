//! Opens files, and files in ZIP archives (JARs, APKs, ...), by one path:
//! the archive's, `!/`, and the file's in it, as Java writes them:
//! `app.apk!/lib/arm64-v8a/libsample.so`; and so on, for an archive in an
//! archive: `app.ear!/web.war!/WEB-INF/lib/a.jar`.
//!
//! A file that is there by the whole path is that file, whatever is in its
//! name.

use std::io;
use std::path::{Path, PathBuf};

use turbonop_mmap::Mmap;
use turbonop_zip::Archive;

#[cfg(test)]
use turbonop_global_alloc as _;

/// What is between an archive's path and a path in it.
pub const SEPARATOR: &str = "!/";

/// The bytes of the file at `path`: mapped, or unpacked from the archive
/// that it is in.
///
/// # Errors
///
/// If it can't be read, or isn't there: of an archive's file, which of the
/// two.
pub fn open(path: impl AsRef<Path>) -> io::Result<Mmap> {
    let path = path.as_ref();
    let missing = match Mmap::open(path) {
        Ok(map) => return Ok(map),
        Err(e) => e,
    };
    let Some((archive, member)) = split(path) else {
        return Err(missing);
    };
    let map = Mmap::open(&archive).map_err(|e| {
        let what = format!("{}: {e}", archive.display());
        io::Error::new(e.kind(), what)
    })?;
    let mut data: Option<Vec<u8>> = None;
    for name in member.split(SEPARATOR) {
        let next = read(data.as_deref().unwrap_or(&map), name)?;
        data = Some(next);
    }
    Ok(data.map_or(map, Mmap::from))
}

/// The archive that `path` is in, a file, and its path there; none, if it
/// is in none.
pub fn split(path: &Path) -> Option<(PathBuf, String)> {
    let text = path.to_str()?;
    let text = if cfg!(windows) {
        text.replace("!\\", SEPARATOR)
    } else {
        text.to_string()
    };
    // (The first that is a file: directories may have a `!` too.)
    text.match_indices(SEPARATOR).find_map(|(at, _)| {
        let archive = Path::new(&text[..at]);
        let member = &text[at + SEPARATOR.len()..];
        let member = if cfg!(windows) {
            member.replace('\\', "/")
        } else {
            member.to_string()
        };
        archive.is_file().then(|| (archive.to_path_buf(), member))
    })
}

fn read(data: &[u8], name: &str) -> io::Result<Vec<u8>> {
    let wrong = |e: turbonop_core::Error| io::Error::new(io::ErrorKind::InvalidData, e.to_string());
    let archive = Archive::parse(data).map_err(wrong)?;
    let entry = archive.find(name).filter(|e| !e.is_dir());
    let entry = entry.ok_or_else(|| {
        let what = format!("the archive has no file {name}");
        io::Error::new(io::ErrorKind::NotFound, what)
    })?;
    Ok(archive.read(entry).map_err(wrong)?.into_owned())
}

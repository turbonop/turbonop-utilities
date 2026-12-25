//! Opens files, and files in archives (JARs, APKs, ..., static libraries,
//! and a Java runtime's image), by one path: the archive's, `!/`, and the file's in it, as
//! Java writes them: `app.apk!/lib/arm64-v8a/libsample.so`,
//! `core.lib!/parser.obj`; and so on, for an archive in an archive:
//! `app.ear!/web.war!/WEB-INF/lib/a.jar`.
//!
//! A static library's member is named as the library names it, or by its
//! file name alone if no other has that one. Of several members with one
//! name, `#2` after it is the second, and so on.
//!
//! A file that is there by the whole path is that file, whatever is in its
//! name.

use std::borrow::Cow;
use std::io;
use std::path::{Path, PathBuf};

use turbonop_java::runtime_image::{RuntimeImage, is_runtime_image};
use turbonop_mmap::Mmap;
use turbonop_zip::Archive;

mod library;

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
        // (Where a thin library's files are is known only of one that is
        // a file itself.)
        let next = match data.as_deref() {
            None => read(&map, Some(&archive), name)?,
            Some(data) => read(data, None, name)?,
        };
        data = Some(next.into_owned());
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

/// The file `name` of the archive `data`, which is the file at `path`, if
/// it is one.
fn read<'a>(data: &'a [u8], path: Option<&Path>, name: &str) -> io::Result<Cow<'a, [u8]>> {
    if turbonop_archive::Archive::is_archive(data) {
        return library::read(data, path, name);
    }
    let wrong = |e: turbonop_core::Error| io::Error::new(io::ErrorKind::InvalidData, e.to_string());
    if is_runtime_image(data) {
        let image = RuntimeImage::parse(data).map_err(wrong)?;
        let mut files = image.resources.iter().filter(|r| !r.is_directory());
        let file = files.find(|r| r.name() == name).ok_or_else(|| {
            let what = format!("the runtime image has no file {name}");
            io::Error::new(io::ErrorKind::NotFound, what)
        })?;
        return image.read(file).map_err(wrong);
    }
    let archive = Archive::parse(data).map_err(wrong)?;
    let entry = archive.find(name).filter(|e| !e.is_dir());
    let entry = entry.ok_or_else(|| {
        let what = format!("the archive has no file {name}");
        io::Error::new(io::ErrorKind::NotFound, what)
    })?;
    archive.read(entry).map_err(wrong)
}

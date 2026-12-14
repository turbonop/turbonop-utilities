//! Files as they are named and by what they hold.

use std::path::Path;

use turbonop_archive::Archive;
use turbonop_coff_object::import_object::ImportObject;

/// What a file holds, by its first bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum InputKind {
    /// A COFF object (or `/bigobj`).
    Object,
    /// An LTCG (`/GL`) object.
    Ltcg,
    /// A short import object.
    Import,
    /// A library.
    Library,
    /// A compiled resource file (`.res`).
    Resources,
    /// Something else.
    Unknown,
}

/// What `data` is.
pub fn identify(data: &[u8]) -> InputKind {
    if Archive::is_archive(data) {
        InputKind::Library
    } else if ImportObject::is_import_object(data) {
        InputKind::Import
    } else if turbonop_coff_object::ltcg::LtcgObject::is_ltcg(data) {
        InputKind::Ltcg
    } else if data.len() >= 32 && data[..8] == [0, 0, 0, 0, 0x20, 0, 0, 0] {
        InputKind::Resources
    } else {
        InputKind::Object
    }
}

/// What the command line's input `path` is, by its first bytes.
pub(crate) fn input_kind(path: &str) -> crate::paths::InputKind {
    let mut head = [0u8; 32];
    let read = std::fs::File::open(path).and_then(|mut f| std::io::Read::read(&mut f, &mut head));
    match read {
        Ok(n) => crate::paths::identify(&head[..n]),
        // (Not found as named: a library on `LIB`'s path, by its
        // extension.)
        Err(_)
            if std::path::Path::new(path)
                .extension()
                .is_some_and(|e| e.eq_ignore_ascii_case("lib")) =>
        {
            crate::paths::InputKind::Library
        }
        Err(_) => crate::paths::InputKind::Unknown,
    }
}

/// `path` made full as link.exe makes it, which is how it names a module's
/// object or library: `GetFullPathNameW`'s, `.` and `..` resolved, separators
/// made `\`, repeated ones folded (`LIB`'s `...\Windows Kits\10\\lib\...`, as
/// vcvars sets it, or a relative `libs/x.lib`).
#[cfg(windows)]
pub fn full_path(path: impl AsRef<Path>) -> String {
    let path = path.as_ref();
    std::path::absolute(path)
        .unwrap_or_else(|_| path.to_path_buf())
        .to_string_lossy()
        .into_owned()
}

/// `path` made full as link.exe would (elsewhere than Windows: `\` and
/// `/` both separators, `.` and `..` resolved by their names alone).
#[cfg(not(windows))]
pub fn full_path(path: impl AsRef<Path>) -> String {
    let given = path.as_ref().to_string_lossy().replace('\\', "/");
    let whole = if given.starts_with('/') {
        given
    } else {
        let cwd = std::env::current_dir().unwrap_or_default();
        format!("{}/{given}", cwd.to_string_lossy())
    };
    let mut parts: Vec<&str> = Vec::new();
    for part in whole.split('/') {
        match part {
            "" | "." => {}
            ".." => {
                parts.pop();
            }
            p => parts.push(p),
        }
    }
    format!("/{}", parts.join("/"))
}

/// A file's module's name and object name, as its PDB names them: a
/// library member's, the member and the library; an object's, its path.
pub(crate) fn module_key(name: &str) -> (Vec<u8>, Vec<u8>) {
    match crate::diagnostic::library_and_member(name) {
        Some((library, member)) => (member.as_bytes().to_vec(), full_path(library).into_bytes()),
        None => {
            let abs = full_path(name).into_bytes();
            (abs.clone(), abs)
        }
    }
}

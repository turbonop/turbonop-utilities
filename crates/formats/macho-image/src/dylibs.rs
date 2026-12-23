//! The libraries an image links (`LC_LOAD_DYLIB` and its kin), its own
//! install name, its run paths, and the dyld info tables' places.

use alloc::vec::Vec;

use turbonop_macho::{LoadCommand, LoadCommandType, MachO};

use crate::ImageFile;

/// A library an image links (a `dylib_command`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Dylib<'d> {
    /// The load command (`LC_LOAD_DYLIB`, `LC_LOAD_WEAK_DYLIB`, ...).
    pub cmd: LoadCommandType,
    /// Its install name.
    pub name: &'d [u8],
    pub current_version: u32,
    pub compatibility_version: u32,
    /// The command's size (`cmdsize`).
    pub size: u32,
}

impl<'d> Dylib<'d> {
    /// The library's short name, as LLVM's tools give it (llvm-objdump
    /// names a bind's library so): a framework's name (`Foundation` of
    /// `.../Foundation.framework/Versions/C/Foundation`), or a library's
    /// without its directory, version letter, and extension (`libSystem`
    /// of `/usr/lib/libSystem.B.dylib`); else the whole install name.
    pub fn short_name(&self) -> &'d [u8] {
        match library_short_name(self.name) {
            Some(short) if !short.is_empty() => short,
            _ => self.name,
        }
    }
}

/// LLVM's `guessLibraryShortName`, step for step (its quirks too): a
/// framework's name, a `.dylib`'s or `.qtx`'s short name (without a
/// `_debug` or `_profile` suffix), or `None` if the install name is
/// neither.
pub fn library_short_name(name: &[u8]) -> Option<&[u8]> {
    let n = name.len();
    // (StringRef's rfind: the last at an index below `from`.)
    let rfind = |c: u8, from: usize| name[..from.min(n)].iter().rposition(|&x| x == c);
    let substr = |start: usize, len: usize| {
        let s = start.min(n);
        &name[s..s.saturating_add(len).min(n)]
    };
    let slice = |start: usize, end: usize| {
        let s = start.min(n);
        &name[s..end.min(n).max(s)]
    };
    const FRAMEWORK: &[u8] = b".framework/";
    'framework: {
        let Some(a) = rfind(b'/', n).filter(|&a| a != 0) else {
            break 'framework;
        };
        let mut last = &name[a + 1..];
        if let Some(i) = last.iter().rposition(|&x| x == b'_')
            && last.len() >= 2
            && matches!(&last[i..], b"_debug" | b"_profile")
        {
            last = &last[..i];
        }
        // Foo.framework/Foo
        let b = rfind(b'/', a);
        let at = b.map_or(0, |b| b + 1);
        if substr(at, last.len()) == last && substr(at + last.len(), FRAMEWORK.len()) == FRAMEWORK {
            return Some(last);
        }
        // Foo.framework/Versions/A/Foo
        let Some(b) = b else {
            break 'framework;
        };
        let Some(c) = rfind(b'/', b).filter(|&c| c != 0) else {
            break 'framework;
        };
        if !name[c + 1..].starts_with(b"Versions/") {
            break 'framework;
        }
        let at = rfind(b'/', c).map_or(0, |d| d + 1);
        if substr(at, last.len()) == last && substr(at + last.len(), FRAMEWORK.len()) == FRAMEWORK {
            return Some(last);
        }
    }
    let a = rfind(b'.', n).filter(|&a| a != 0)?;
    // (A version letter's ".A" before the extension, taken off.)
    let unversioned = |lib: &'_ [u8]| -> usize {
        if lib.len() >= 3 && lib[lib.len() - 2] == b'.' {
            lib.len() - 2
        } else {
            lib.len()
        }
    };
    match &name[a..] {
        b".dylib" => {
            let mut a = a;
            if a >= 3 && name[a - 2] == b'.' {
                a -= 2;
            }
            let b = rfind(b'/', a).map_or(0, |b| b + 1);
            let lib = match rfind(b'_', n) {
                Some(i) if i != b && matches!(slice(i, a), b"_debug" | b"_profile") => slice(b, i),
                _ => slice(b, a),
            };
            Some(&lib[..unversioned(lib)])
        }
        b".qtx" => {
            let lib = match rfind(b'/', a) {
                None => slice(0, a),
                Some(b) => slice(b + 1, a),
            };
            Some(&lib[..unversioned(lib)])
        }
        _ => None,
    }
}

/// `LC_DYLD_INFO` / `LC_DYLD_INFO_ONLY`: (offset, size) of each table.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DyldInfo {
    pub rebase: (u32, u32),
    pub bind: (u32, u32),
    pub weak_bind: (u32, u32),
    pub lazy_bind: (u32, u32),
    pub export: (u32, u32),
}

impl<'d> ImageFile<'d> {
    /// The libraries the image links: `LC_LOAD_DYLIB`, `LC_LOAD_WEAK_DYLIB`,
    /// `LC_REEXPORT_DYLIB`, `LC_LAZY_LOAD_DYLIB`, and `LC_LOAD_UPWARD_DYLIB`,
    /// in order (a bind's library ordinal is its index here, from 1).
    pub fn dylibs(&self) -> Vec<Dylib<'d>> {
        self.dylib_commands(|cmd| {
            matches!(
                cmd,
                LoadCommandType::LOAD_DYLIB
                    | LoadCommandType::LOAD_WEAK_DYLIB
                    | LoadCommandType::REEXPORT_DYLIB
                    | LoadCommandType::LAZY_LOAD_DYLIB
                    | LoadCommandType::LOAD_UPWARD_DYLIB
            )
        })
    }

    /// What a library says of itself (`LC_ID_DYLIB`): its install name and
    /// versions.
    pub fn own_dylib(&self) -> Option<Dylib<'d>> {
        self.dylib_commands(|cmd| cmd == LoadCommandType::ID_DYLIB)
            .into_iter()
            .next()
    }

    fn dylib_commands(&self, which: impl Fn(LoadCommandType) -> bool) -> Vec<Dylib<'d>> {
        self.load_commands()
            .iter()
            .filter(|lc| which(lc.cmd))
            .map(|lc| Dylib {
                cmd: lc.cmd,
                name: self.macho.command_string(lc, 8).unwrap_or_default(),
                current_version: self.macho.read_u32(lc.offset + 16).unwrap_or(0),
                compatibility_version: self.macho.read_u32(lc.offset + 20).unwrap_or(0),
                size: lc.size,
            })
            .collect()
    }

    /// The image's own install name (`LC_ID_DYLIB`), for a library.
    pub fn install_name(&self) -> Option<&'d [u8]> {
        let lc = self
            .load_commands()
            .iter()
            .find(|lc| lc.cmd == LoadCommandType::ID_DYLIB)?;
        self.macho.command_string(lc, 8)
    }

    /// The run paths (`LC_RPATH`), in order.
    pub fn rpaths(&self) -> Vec<&'d [u8]> {
        self.load_commands()
            .iter()
            .filter(|lc| lc.cmd == LoadCommandType::RPATH)
            .filter_map(|lc| self.macho.command_string(lc, 8))
            .collect()
    }

    /// The dyld info tables of a load command (`LC_DYLD_INFO`/`_ONLY`).
    pub fn dyld_info(&self, lc: &LoadCommand<'_>) -> Option<DyldInfo> {
        DyldInfo::read(&self.macho, lc)
    }
}

impl DyldInfo {
    /// The tables `lc` (an `LC_DYLD_INFO`/`_ONLY` command of `macho`)
    /// locates. (Images have them; an object's would be read the same.)
    pub fn read(macho: &MachO<'_>, lc: &LoadCommand<'_>) -> Option<DyldInfo> {
        let f: [u32; 10] = macho.command_words(lc)?;
        Some(DyldInfo {
            rebase: (f[0], f[1]),
            bind: (f[2], f[3]),
            weak_bind: (f[4], f[5]),
            lazy_bind: (f[6], f[7]),
            export: (f[8], f[9]),
        })
    }
}

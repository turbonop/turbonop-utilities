//! .NET applications in one file: a native host for the application, and
//! after it the application's files, as `dotnet publish` puts them there
//! (`PublishSingleFile`).
//!
//! The host's data has a marker, which every host has, and before it the
//! offset of the bundle's header, which is 0 in a host with no application
//! in it. The header has the format's version (1 for .NET Core 3, 2 for .NET
//! 5, 6 for .NET 6 and later), an identifier, from version 2 on where the
//! application's configuration is, and a list of its files: where each is,
//! its size, from version 6 on its size compressed (raw deflate), if it is,
//! what kind of file it is, and its path. Numbers are little-endian, on
//! every system.

use std::borrow::Cow;
use std::ops::Range;

use turbonop_core::{ErrorKind, Result};

use crate::reader::Cursor;

/// What says that a program is .NET's host for an application, in its data:
/// the eight bytes before it are the offset of the bundle in it.
pub const MARKER: [u8; 32] = [
    0x8b, 0x12, 0x02, 0xb9, 0x6a, 0x61, 0x20, 0x38, 0x72, 0x7b, 0x93, 0x02, 0x14, 0xd7, 0xa0, 0x32,
    0x13, 0xf5, 0xb9, 0xe6, 0xef, 0xae, 0x33, 0x18, 0xee, 0x3b, 0x2d, 0xce, 0x24, 0xb3, 0x6a, 0xae,
];

/// The first version whose header says where the configuration is.
const WITH_CONFIGURATION: u32 = 2;
/// The first version whose files may be compressed.
const WITH_COMPRESSION: u32 = 6;

/// What kind of file one of an application's is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FileKind {
    /// An assembly.
    Assembly,
    /// A native library.
    NativeLibrary,
    /// `<name>.deps.json`: what the application depends on.
    Dependencies,
    /// `<name>.runtimeconfig.json`: the runtime it is for.
    RuntimeConfiguration,
    /// Debug information.
    Symbols,
    /// Any other (type 0, which older bundlers say of configuration too), or
    /// a type that isn't known.
    Other(u8),
}

impl FileKind {
    fn of(byte: u8) -> Self {
        match byte {
            1 => FileKind::Assembly,
            2 => FileKind::NativeLibrary,
            3 => FileKind::Dependencies,
            4 => FileKind::RuntimeConfiguration,
            5 => FileKind::Symbols,
            other => FileKind::Other(other),
        }
    }

    /// It in words.
    pub fn name(self) -> &'static str {
        match self {
            FileKind::Assembly => "assembly",
            FileKind::NativeLibrary => "native library",
            FileKind::Dependencies => "dependencies",
            FileKind::RuntimeConfiguration => "runtime configuration",
            FileKind::Symbols => "symbols",
            FileKind::Other(_) => "file",
        }
    }
}

/// One of the application's files.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BundledFile {
    /// Its path, from the application's directory (`/` between its parts).
    pub path: String,
    /// What the bundler took it for.
    pub kind: FileKind,
    /// Where it is in the program's file.
    pub offset: u64,
    /// Its size.
    pub size: u64,
    /// Its size there, if it is compressed.
    pub compressed: Option<u64>,
}

impl BundledFile {
    /// The bytes of the program's file it has.
    pub fn range(&self) -> Range<u64> {
        let size = self.compressed.unwrap_or(self.size);
        self.offset..self.offset.saturating_add(size)
    }

    /// Its bytes, as `data`, the program's file, has them: compressed, if
    /// they are (raw deflate). None, if they aren't all there.
    pub fn stored<'d>(&self, data: &'d [u8]) -> Option<&'d [u8]> {
        let Range { start, end } = self.range();
        data.get(usize::try_from(start).ok()?..usize::try_from(end).ok()?)
    }
}

/// An application in the file of its host.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Bundle {
    /// The format's version: its major number, and its minor one.
    pub version: (u32, u32),
    /// What tells it from another application's, or another build's.
    pub id: String,
    /// Where its header and list of files are in the program's file.
    pub header: Range<u64>,
    /// Its files, as listed.
    pub files: Vec<BundledFile>,
    /// Why the rest of its list can't be read, if it is damaged.
    pub damage: Option<turbonop_core::Error>,
}

/// What a program that may be .NET's host has in it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Host {
    /// No application: that is beside it.
    Alone,
    /// An application, whose header is at this offset.
    WithBundle(u64),
}

/// Whether the program `data` is .NET's host for an application, by its
/// marker, which is looked for in `places` (its sections of data; or all of
/// it); and whether the application is in it.
pub fn host(data: &[u8], places: impl IntoIterator<Item = Range<u64>>) -> Option<Host> {
    places.into_iter().find_map(|place| {
        let (start, end) = (
            usize::try_from(place.start).ok()?,
            usize::try_from(place.end).unwrap_or(usize::MAX),
        );
        let bytes = data.get(start..end.min(data.len()))?;
        let at = memchr::memmem::find(bytes, &MARKER)?;
        let before = bytes.get(at.checked_sub(8)?..at)?;
        let offset = u64::from_le_bytes(before.try_into().ok()?);
        Some(match offset {
            0 => Host::Alone,
            offset => Host::WithBundle(offset),
        })
    })
}

/// The application in the program `data`, if it is a host with one whose
/// header reads: its marker is looked for as [`host`] does.
pub fn find(data: &[u8], places: impl IntoIterator<Item = Range<u64>>) -> Option<Bundle> {
    match host(data, places)? {
        Host::Alone => None,
        Host::WithBundle(offset) => Bundle::parse(data, offset).ok(),
    }
}

impl Bundle {
    /// The bundle in the program `data` whose header is at `offset`. (The
    /// files listed before damage to the list are its.)
    ///
    /// # Errors
    ///
    /// If its header can't be read, or is of a version that isn't known.
    pub fn parse(data: &[u8], offset: u64) -> Result<Self> {
        let start = usize::try_from(offset).unwrap_or(usize::MAX);
        let mut c = Cursor::new(data);
        c.seek(start, "bundle header")?;
        let version = (c.u32("bundle version")?, c.u32("bundle version")?);
        if !(1..=WITH_COMPRESSION).contains(&version.0) {
            return Err(c.error(ErrorKind::Unsupported, "bundle version"));
        }
        let count = c.u32("bundle file count")?;
        let id = string(&mut c, "bundle identifier")?;
        if version.0 >= WITH_CONFIGURATION {
            // (Where `.deps.json` and `.runtimeconfig.json` are, which the
            // list has too; and flags.)
            c.bytes(5 * 8, "bundle configuration")?;
        }
        let mut files = Vec::new();
        let mut damage = None;
        for _ in 0..count {
            match file(&mut c, version.0) {
                Ok(f) => files.push(f),
                Err(e) => {
                    damage = Some(e);
                    break;
                }
            }
        }
        Ok(Self {
            version,
            id,
            header: offset..c.pos() as u64,
            files,
            damage,
        })
    }

    /// The bytes of the program's file that are the bundle's: from the first
    /// of its files to its end, which its header is at.
    pub fn range(&self) -> Range<u64> {
        let start = self.files.iter().map(|f| f.offset).min();
        let end = self.files.iter().map(|f| f.range().end).max();
        let Range { start: s, end: e } = self.header;
        start.unwrap_or(s).min(s)..end.unwrap_or(e).max(e)
    }

    /// The file whose path is `path`, in any case if none has it as it is.
    pub fn find(&self, path: &str) -> Option<&BundledFile> {
        let exact = self.files.iter().find(|f| f.path == path);
        exact.or_else(|| {
            let same = |f: &&BundledFile| f.path.eq_ignore_ascii_case(path);
            self.files.iter().find(same)
        })
    }
}

fn file(c: &mut Cursor<'_>, version: u32) -> Result<BundledFile> {
    let offset = c.u64("bundled file's offset")?;
    let size = c.u64("bundled file's size")?;
    let compressed = match version >= WITH_COMPRESSION {
        true => c.u64("bundled file's compressed size")?,
        false => 0,
    };
    let kind = FileKind::of(c.u8("bundled file's type")?);
    Ok(BundledFile {
        path: string(c, "bundled file's path")?,
        kind,
        offset,
        size,
        compressed: (compressed != 0).then_some(compressed),
    })
}

/// A string as .NET's `BinaryWriter` writes it: its length in bytes, 7 bits
/// at a time, and UTF-8.
fn string(c: &mut Cursor<'_>, what: &'static str) -> Result<String> {
    let length = c.leb_u32(what)?;
    let bytes = c.bytes(length as usize, what)?;
    let text: Cow<'_, str> = String::from_utf8_lossy(bytes);
    Ok(text.into_owned())
}

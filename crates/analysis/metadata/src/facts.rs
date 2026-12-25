//! What a program needs to know of a file before asking more of it: its
//! format and kind, its architectures, and where its debug information is.

use std::path::{Path, PathBuf};

use serde::Serialize;
use turbonop_debuginfo::DebugInfo;
use turbonop_debuginfo::dwarf_backend::DwarfInfo;
use turbonop_image::{AnyImage, BytecodeKind, FileType, ImageView as _};
use turbonop_macho::SliceChoice;
use turbonop_size::crates::has_rust;

/// The formats the analyses read.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Format {
    /// PE, and COFF objects.
    Pe,
    Elf,
    MachO,
    Wasm,
    /// Java's or Android's bytecode, or an archive of it.
    Bytecode(BytecodeKind),
    /// LLVM bitcode.
    Bitcode,
    /// Archives (static and import libraries).
    Archive,
    Other,
}

impl Format {
    /// Its name in one word.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Format::Pe => "pe",
            Format::Elf => "elf",
            Format::MachO => "macho",
            Format::Wasm => "wasm",
            Format::Bytecode(kind) => kind.word(),
            Format::Bitcode => "llvm-bitcode",
            Format::Archive => "archive",
            Format::Other => "other",
        }
    }
}

impl Serialize for Format {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.word())
    }
}

/// What a file of its format is.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum Kind {
    /// An executable or shared library.
    Linked,
    /// An object, or a library of them.
    Object,
    /// A memory dump.
    Dump,
    /// Debug information apart from its image.
    Debug,
    Other,
}

/// A kind of debug information.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum DebugKind {
    Pdb,
    Dwarf,
    /// A Mach-O image's debug map: its objects' DWARF.
    DebugMap,
    /// A .NET assembly's portable PDB: its source lines, and its locals'
    /// names (all else is in the assembly's metadata).
    PortablePdb,
    /// What names an image's own classes and members, as a .NET assembly's
    /// metadata (without a PDB), a class file, or a DEX file does.
    Metadata,
    /// Found, but not to be read.
    Unreadable,
}

/// An image's debug information.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Debug {
    pub path: PathBuf,
    pub kind: DebugKind,
    /// Whether it is in the image itself.
    pub own: bool,
    /// A debug map's objects.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub objects: Vec<PathBuf>,
}

/// What a file is.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Facts {
    /// Its format and architecture, for a person.
    pub description: String,
    pub size: u64,
    pub format: Format,
    pub kind: Kind,
    /// Its architectures (a universal file's: each), and the one read.
    pub archs: Vec<String>,
    pub arch: Option<String>,
    /// A linked image's debug information, or why none was found.
    pub debug: Option<Debug>,
    pub debug_error: Option<String>,
    /// Whether there is DWARF to dump: its debug information's, or its own.
    #[serde(skip)]
    pub has_dwarf: bool,
    /// Whether there is any Rust in a linked image, as far as its symbols
    /// and debug information say.
    pub rust: bool,
}

impl Facts {
    /// What the file at `path`, whose contents are `data`, is.
    #[must_use]
    pub fn of(path: &Path, data: &[u8], slice: SliceChoice) -> Facts {
        let archive = turbonop_archive::Archive::is_archive(data);
        let image = AnyImage::parse_with(data, slice).ok();
        // (A COFF object is a PE file of kind object, as an ELF or Mach-O
        // object is of its format.)
        let coff = image.is_none() && turbonop_size::objects::is_input(data);
        let format = match image.as_ref().map(AnyImage::format) {
            _ if archive => Format::Archive,
            Some(turbonop_image::Format::Pe | turbonop_image::Format::Coff) => Format::Pe,
            Some(turbonop_image::Format::Elf) => Format::Elf,
            Some(turbonop_image::Format::MachO) => Format::MachO,
            Some(turbonop_image::Format::Wasm) => Format::Wasm,
            Some(turbonop_image::Format::Bytecode(kind)) => Format::Bytecode(kind),
            Some(turbonop_image::Format::Bitcode) => Format::Bitcode,
            None if coff => Format::Pe,
            None => Format::Other,
        };
        let kind = match image.as_ref().map(AnyImage::kind) {
            _ if archive => Kind::Object,
            Some(FileType::Linked) => Kind::Linked,
            Some(FileType::Object) => Kind::Object,
            Some(FileType::Dump) => Kind::Dump,
            Some(FileType::Debug) => Kind::Debug,
            None if coff => Kind::Object,
            None => Kind::Other,
        };
        let archs = match (turbonop_macho::fat_archs(data), &image) {
            (Some(archs), _) => archs
                .iter()
                .map(|a| a.cputype.arch_name(a.cpusubtype))
                .collect(),
            (None, Some(i)) => vec![i.arch().name().to_string()],
            (None, None) => Vec::new(),
        };
        let arch = image.as_ref().map(|i| match i.macho() {
            Some(m) => m.header().cputype.arch_name(m.header().cpusubtype),
            None => i.arch().name().to_string(),
        });
        // Debug information: linked images only (objects' needs relocating).
        let (debug, debug_error, rust) = match &image {
            Some(i) if kind == Kind::Linked => match debug_of(path, i, slice) {
                Ok((d, rust)) => (Some(d), None, rust),
                Err(e) => (None, Some(e.to_string()), has_rust(i, None)),
            },
            _ => (None, None, false),
        };
        // (An object's DWARF, or a debug file's own, is dumped too.)
        let has_dwarf = debug
            .as_ref()
            .is_some_and(|d| matches!(d.kind, DebugKind::Dwarf | DebugKind::DebugMap))
            || (kind != Kind::Linked && DwarfInfo::parse_with(data, slice).is_ok())
            || image
                .as_ref()
                .and_then(AnyImage::static_library)
                .is_some_and(|library| {
                    let mut objects = library.members().iter().map(|m| m.image.data());
                    objects.any(|data| DwarfInfo::parse(data).is_ok())
                });
        Facts {
            description: crate::describe(data),
            size: data.len() as u64,
            format,
            kind,
            archs,
            arch,
            debug,
            debug_error,
            has_dwarf,
            rust,
        }
    }

    /// Whether there is debug information that can be read.
    #[must_use]
    pub fn has_debug(&self) -> bool {
        self.debug
            .as_ref()
            .is_some_and(|d| d.kind != DebugKind::Unreadable)
    }

    /// Whether that is a PDB.
    #[must_use]
    pub fn has_pdb(&self) -> bool {
        self.debug
            .as_ref()
            .is_some_and(|d| d.kind == DebugKind::Pdb)
    }
}

/// The debug information of the image at `path`, and whether there is any
/// Rust in it; or why there is none.
fn debug_of(
    path: &Path,
    image: &AnyImage<'_>,
    slice: SliceChoice,
) -> Result<(Debug, bool), turbonop_program::Error> {
    match turbonop_program::find_debug(path, image, None, slice) {
        Ok((found, data)) => {
            let debug = DebugInfo::parse_with(&data, slice);
            let rust = has_rust(image, debug.as_ref().ok());
            let debug = Debug {
                kind: match debug {
                    Ok(DebugInfo::Pdb(_)) => DebugKind::Pdb,
                    Ok(DebugInfo::Clr(clr)) if clr.pdb().is_some() => DebugKind::PortablePdb,
                    Ok(DebugInfo::Clr(_) | DebugInfo::Bytecode(_)) => DebugKind::Metadata,
                    Ok(_) => DebugKind::Dwarf,
                    Err(_) => DebugKind::Unreadable,
                },
                own: found == path,
                path: found,
                objects: Vec::new(),
            };
            Ok((debug, rust))
        }
        Err(e) => match turbonop_program::Opened::open_with(path, None, slice) {
            Ok(o) if o.is_debug_map() => {
                let debug = Debug {
                    path: path.to_path_buf(),
                    kind: DebugKind::DebugMap,
                    own: true,
                    objects: o.split_paths().map(Path::to_path_buf).collect(),
                };
                // (Its symbols, which it has: a debug map is made of them.)
                Ok((debug, has_rust(image, None)))
            }
            _ => Err(e),
        },
    }
}

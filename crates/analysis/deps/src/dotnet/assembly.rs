//! What a .NET assembly says it needs: the assemblies it refers to, with the
//! types it takes from each, and the native functions its methods are
//! declared to be (P/Invoke).

use std::collections::HashMap;

use turbonop_clr::tables::{
    AssemblyRefRow, CustomAttributeRow, ExportedTypeRow, ImplMapRow, ModuleRefRow, TypeDefRow,
    TypeRefRow,
};
use turbonop_clr::{CliImage, EntryPoint, Metadata, TableId, Token};
use turbonop_pe_image::ImageFile;
use turbonop_pe_image::extras::{COMIMAGE_FLAGS_32BITREQUIRED, COMIMAGE_FLAGS_ILONLY};

use crate::manifest::Version;

/// The most types, or native functions, read of an assembly.
const MAX_NAMES: usize = 1 << 16;
/// How deep a nested type's scopes are followed.
const MAX_NESTING: usize = 64;

/// `PInvokeAttributes`.
mod invoke_flags {
    pub const NO_MANGLE: u16 = 0x0001;
    pub const CHARACTER_SET: u16 = 0x0006;
    pub const UNICODE: u16 = 0x0004;
    pub const AUTO: u16 = 0x0006;
}

/// `AssemblyFlags`: the whole public key is there, not its token.
const PUBLIC_KEY: u32 = 0x0001;

/// `TypeAttributes`: who can use it; and that anyone can.
const TYPE_VISIBILITY: u32 = 0x7;
const TYPE_PUBLIC: u32 = 0x1;

/// Which assembly is meant: what a reference asks for, and what an assembly
/// says it is.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct Identity {
    pub name: String,
    pub version: Version,
    /// Its public key's token, in lower-case hexadecimal (none: it isn't
    /// signed with one).
    pub token: Option<String>,
    /// Its language (empty: none).
    pub culture: String,
}

impl Identity {
    /// How it's shown: its name and version.
    pub fn label(&self) -> String {
        format!("{} {}", self.name, dotted(self.version))
    }

    /// Its version and its key, where they tell two apart.
    pub fn version_and_key(&self) -> String {
        format!(
            "{}, public key {}",
            dotted(self.version),
            self.token.as_deref().unwrap_or("none")
        )
    }
}

/// `version` as text.
pub(crate) fn dotted(version: Version) -> String {
    version.map(|part| part.to_string()).join(".")
}

/// How the name of a native function is looked up.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Spelling {
    /// Only as written.
    pub exact: bool,
    /// Its strings are UTF-16.
    pub wide: bool,
}

impl Spelling {
    /// The names looked for, the first first: a function that takes UTF-16
    /// has a `W` at its end, before one without; one that doesn't, an `A`,
    /// after one without.
    pub fn names(self, name: &str) -> Vec<String> {
        match (self.exact, self.wide) {
            (true, _) => vec![name.to_string()],
            (false, true) => vec![format!("{name}W"), name.to_string()],
            (false, false) => vec![name.to_string(), format!("{name}A")],
        }
    }
}

/// A native library that methods are declared to be in.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct NativeLibrary {
    pub name: String,
    /// Where it is looked for, by the `DefaultDllImportSearchPaths` of the
    /// first method that has it, or the assembly's (`DllImportSearchPath`).
    pub search: Option<u32>,
    /// The functions, once each.
    pub functions: Vec<(String, Spelling)>,
}

/// A reference to another assembly.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Reference {
    pub to: Identity,
    /// The types used of it (of nested ones, the outermost).
    pub types: Vec<String>,
}

/// An assembly, as its metadata has it.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct Assembly {
    pub identity: Identity,
    /// What it was made for (`.NETCoreApp,Version=v8.0`), by its
    /// `TargetFrameworkAttribute`.
    pub target: Option<String>,
    /// The runtime whose metadata it has (`v4.0.30319`).
    pub runtime: String,
    /// Whether it has a method a program starts with.
    pub starts: bool,
    pub references: Vec<Reference>,
    pub libraries: Vec<NativeLibrary>,
}

/// Whether `pe` is an assembly of IL alone.
pub(crate) fn is_il_only(pe: &ImageFile<'_>) -> bool {
    pe.clr()
        .is_some_and(|clr| clr.flags & COMIMAGE_FLAGS_ILONLY != 0)
}

/// Whether `pe` is an assembly that a process for any processor loads.
pub(crate) fn is_for_any_processor(pe: &ImageFile<'_>) -> bool {
    pe.machine() == turbonop_coff::Machine::I386
        && pe.clr().is_some_and(|clr| {
            clr.flags & COMIMAGE_FLAGS_ILONLY != 0 && clr.flags & COMIMAGE_FLAGS_32BITREQUIRED == 0
        })
}

/// The assembly `pe` is; `None` if it has no metadata that can be read.
pub(crate) fn read(pe: &ImageFile<'_>) -> Option<Assembly> {
    let image = CliImage::parse(pe).ok()??;
    let md = image.metadata();
    Some(Assembly {
        identity: identity(md),
        target: target(md),
        runtime: md.version().into_owned(),
        starts: image.entry_point() != EntryPoint::None,
        references: references(md),
        libraries: libraries(md),
    })
}

/// What the assembly `pe` is says it is.
pub(crate) fn identity_of(pe: &ImageFile<'_>) -> Option<Identity> {
    let image = CliImage::parse(pe).ok()??;
    Some(identity(image.metadata()))
}

fn identity(md: &Metadata<'_>) -> Identity {
    let Some(row) = md.assembly() else {
        return Identity::default();
    };
    Identity {
        name: md.string(row.name).into_owned(),
        version: [
            row.major_version.into(),
            row.minor_version.into(),
            row.build_number.into(),
            row.revision_number.into(),
        ],
        token: md
            .blob(row.public_key)
            .ok()
            .filter(|key| !key.is_empty())
            .map(token_of),
        culture: md.string(row.culture).into_owned(),
    }
}

/// The token of the public key `key`: the last eight bytes of its SHA-1, the
/// last first.
fn token_of(key: &[u8]) -> String {
    use sha1::Digest as _;
    let digest = sha1::Sha1::digest(key);
    digest.iter().rev().take(8).map(hexadecimal).collect()
}

fn hexadecimal(byte: &u8) -> String {
    format!("{byte:02x}")
}

fn full_name(
    md: &Metadata<'_>,
    namespace: turbonop_clr::StringIndex,
    name: turbonop_clr::StringIndex,
) -> String {
    let (namespace, name) = (md.string(namespace), md.string(name));
    if namespace.is_empty() {
        name.into_owned()
    } else {
        format!("{namespace}.{name}")
    }
}

fn references(md: &Metadata<'_>) -> Vec<Reference> {
    let mut out: Vec<Reference> = md
        .tables()
        .iter::<AssemblyRefRow>()
        .take(MAX_NAMES)
        .map(|(_, row)| {
            let key = md.blob(row.public_key_or_token).unwrap_or_default();
            Reference {
                to: Identity {
                    name: md.string(row.name).into_owned(),
                    version: [
                        row.major_version.into(),
                        row.minor_version.into(),
                        row.build_number.into(),
                        row.revision_number.into(),
                    ],
                    token: match key {
                        [] => None,
                        key if row.flags & PUBLIC_KEY != 0 => Some(token_of(key)),
                        token => Some(token.iter().map(hexadecimal).collect()),
                    },
                    culture: md.string(row.culture).into_owned(),
                },
                types: Vec::new(),
            }
        })
        .collect();
    let mut seen = std::collections::HashSet::new();
    for (_, row) in md.tables().iter::<TypeRefRow>().take(MAX_NAMES) {
        // (A nested type's scope is the one it is in.)
        let mut row = row;
        for _ in 0..MAX_NESTING {
            if row.resolution_scope.table() != Some(TableId::TypeRef) {
                break;
            }
            let Some(outer) = md.row::<TypeRefRow>(row.resolution_scope.rid()) else {
                break;
            };
            row = outer;
        }
        if row.resolution_scope.table() != Some(TableId::AssemblyRef) {
            continue;
        }
        let of = row.resolution_scope.rid();
        let name = full_name(md, row.type_namespace, row.type_name);
        if let Some(reference) = (of as usize).checked_sub(1).and_then(|i| out.get_mut(i))
            && seen.insert((of, name.clone()))
        {
            reference.types.push(name);
        }
    }
    out
}

fn libraries(md: &Metadata<'_>) -> Vec<NativeLibrary> {
    let of_assembly = search_paths(md, Token::new(TableId::Assembly, 1));
    let mut out: Vec<NativeLibrary> = Vec::new();
    let mut places: HashMap<String, usize> = HashMap::new();
    let mut seen = std::collections::HashSet::new();
    for (_, row) in md.tables().iter::<ImplMapRow>().take(MAX_NAMES) {
        let Some(module) = md.row::<ModuleRefRow>(row.import_scope) else {
            continue;
        };
        let name = md.string(module.name).into_owned();
        // (A C++/CLI image's own native functions are in no library.)
        if name.is_empty() {
            continue;
        }
        let place = *places.entry(name.clone()).or_insert_with(|| {
            let of_method = row
                .member_forwarded
                .token()
                .and_then(|method| search_paths(md, method));
            out.push(NativeLibrary {
                name: name.clone(),
                search: of_method.or(of_assembly),
                functions: Vec::new(),
            });
            out.len() - 1
        });
        let function = md.string(row.import_name).into_owned();
        let characters = row.mapping_flags & invoke_flags::CHARACTER_SET;
        let spelling = Spelling {
            exact: row.mapping_flags & invoke_flags::NO_MANGLE != 0,
            // (`Auto` is UTF-16 on Windows.)
            wide: characters == invoke_flags::UNICODE || characters == invoke_flags::AUTO,
        };
        if seen.insert((place, function.clone(), spelling.exact, spelling.wide)) {
            out[place].functions.push((function, spelling));
        }
    }
    out
}

/// The attributes of `of` whose type is `name`: their values.
fn attributes<'m>(md: &'m Metadata<'_>, of: Token, name: &str) -> impl Iterator<Item = &'m [u8]> {
    let name = name.to_string();
    md.custom_attributes(of).into_iter().filter_map(move |rid| {
        let row = md.row::<CustomAttributeRow>(rid)?;
        let constructor = md.member_name(row.ty.token()?).ok()?;
        constructor
            .contains(&format!("{name}::.ctor"))
            .then(|| md.blob(row.value).ok())?
    })
}

/// The value of `of`'s `DefaultDllImportSearchPathsAttribute`.
fn search_paths(md: &Metadata<'_>, of: Token) -> Option<u32> {
    let name = "System.Runtime.InteropServices.DefaultDllImportSearchPathsAttribute";
    let value = attributes(md, of, name).next()?;
    // (Its prolog, then the one argument.)
    let argument = value.get(2..6)?;
    Some(u32::from_le_bytes(argument.try_into().ok()?))
}

/// What the assembly was made for.
fn target(md: &Metadata<'_>) -> Option<String> {
    let name = "System.Runtime.Versioning.TargetFrameworkAttribute";
    let value = attributes(md, Token::new(TableId::Assembly, 1), name).next()?;
    let (length, at) = turbonop_clr::reader::decode_compressed_u32(value.get(2..)?)?;
    let start = at.checked_add(2)?;
    let text = value.get(start..start.checked_add(length as usize)?)?;
    Some(String::from_utf8_lossy(text).into_owned())
}

/// A type an assembly has.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Type {
    pub name: String,
    /// The assembly that has it, if this one only says where it is.
    pub forwarded_to: Option<Identity>,
    /// Whether any other assembly can use it (and not only its friends).
    pub public: bool,
}

/// The types an assembly has, in its tables' order (but those nested in
/// others).
pub(crate) fn types(pe: &ImageFile<'_>) -> Option<Vec<Type>> {
    let image = CliImage::parse(pe).ok()??;
    let md = image.metadata();
    let mut out = Vec::new();
    for (rid, row) in md.tables().iter::<TypeDefRow>() {
        if md.enclosing_type(rid).is_none() {
            out.push(Type {
                name: full_name(md, row.type_namespace, row.type_name),
                forwarded_to: None,
                public: row.flags & TYPE_VISIBILITY == TYPE_PUBLIC,
            });
        }
    }
    let assemblies = references(md);
    for (_, row) in md.tables().iter::<ExportedTypeRow>() {
        let to = match row.implementation.table() {
            Some(TableId::AssemblyRef) => (row.implementation.rid() as usize)
                .checked_sub(1)
                .and_then(|i| assemblies.get(i))
                .map(|r| r.to.clone()),
            // (In another file of the assembly.)
            Some(TableId::File) => None,
            // (A nested one: with the type it is in.)
            _ => continue,
        };
        out.push(Type {
            name: full_name(md, row.type_namespace, row.type_name),
            forwarded_to: to,
            public: true,
        });
    }
    Some(out)
}

//! What a file holds, as its own tables say: its sections, symbols,
//! relocations, imports, and exports; and of a static library, or a universal
//! file, those of each file in it. It is `dump`'s answer for programs, the
//! same for every format.
//!
//! # Evidence
//!
//! Every object in testdata, alone or in a library (790 of them: COFF, ELF,
//! Mach-O, WebAssembly, and bitcode), was compared with llvm-readobj (LLVM 24)
//! once, by a script: as many symbols and relocations, and the same names of
//! symbols (but WebAssembly's, which it numbers otherwise). The tests
//! (`apps/hexcavator/tests/it/contents.rs`) keep a library's members the same
//! as the files alone.

use std::path::{Path, PathBuf};

use serde::Serialize;
use turbonop_archive::{Archive, Member as ArchiveMember};
use turbonop_coff_object::import_object::{ImportNameType, ImportObject, ImportType};
use turbonop_coff_object::ltcg::LtcgObject;
use turbonop_demangle::Demangler;
use turbonop_image::{AnyImage, ExportTarget, FileType, ImageView, Imported, SectionFlags};
use turbonop_object::{Binding, Definition};

use crate::{Address, Error, Session, format_word};

mod object;

/// Which files, and what of them.
#[derive(Clone, Copy, Debug)]
pub struct Request<'a> {
    /// The files: each is answered of, whatever it is.
    pub files: &'a [PathBuf],
    /// What to say of each.
    pub parts: Parts,
}

/// What to say of a file.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Parts {
    /// Its sections, and segments.
    pub sections: bool,
    /// Its symbols.
    pub symbols: bool,
    /// Its relocations: an object's own, or those its loader applies.
    pub relocations: bool,
    /// The libraries it needs, and what it imports.
    pub imports: bool,
    /// What it exports.
    pub exports: bool,
}

impl Parts {
    /// Everything.
    pub fn all() -> Self {
        Self {
            sections: true,
            symbols: true,
            relocations: true,
            imports: true,
            exports: true,
        }
    }

    /// Whether anything is asked for.
    pub fn any(self) -> bool {
        self != Self::default()
    }
}

/// What the files hold.
#[derive(Clone, Debug, Serialize)]
pub struct Response {
    /// The files, in the order they were asked of.
    pub files: Vec<File>,
}

/// A file.
#[derive(Clone, Debug, Serialize)]
pub struct File {
    /// It, as it was given.
    pub path: PathBuf,
    /// What it holds, or why it can't be read.
    #[serde(flatten)]
    pub outcome: Outcome,
}

/// What a file holds, if it could be read.
#[derive(Clone, Debug, Serialize)]
#[serde(untagged)]
pub enum Outcome {
    /// What it holds.
    Read(Box<Contents>),
    /// It couldn't be read.
    Unread {
        /// Why.
        error: String,
    },
}

/// What a file, or one in it, holds. (What wasn't asked for, or it has no
/// such table of, is left out.)
#[derive(Clone, Debug, Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Contents {
    /// What it is: `image`, `object`, `debug` (debug information apart from
    /// its image), `dump` (a process's memory), `static-library`, `universal`
    /// (a file of several architectures'), `import` (a COFF import object),
    /// `intermediate` (an object of Visual C++'s intermediate language), or
    /// `other`.
    pub kind: &'static str,
    /// Its format.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub format: Option<&'static str>,
    /// The instruction set of its code.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub arch: Option<String>,
    /// Its size.
    pub size: u64,
    /// Where it is loaded, unless it is moved: a linked image's.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub preferred_base: Option<Address>,
    /// Where it starts running.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub entry_address: Option<Address>,
    /// An image's segments, if its format has them beside its sections.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub segments: Option<Vec<Segment>>,
    /// Its sections, each of an object's with its relocations.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sections: Option<Vec<Section>>,
    /// Its symbols: an object's all, and an image's those with addresses.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub symbols: Option<Vec<Symbol>>,
    /// The relocations an image's loader applies.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub relocations: Option<Vec<Relocation>>,
    /// The libraries an image needs.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub libraries: Option<Vec<Library>>,
    /// What an image's loader fills in with addresses in others.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub imports: Option<Vec<Import>>,
    /// What an image exports.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub exports: Option<Vec<Export>>,
    /// What an import object imports.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub import: Option<ImportedSymbol>,
    /// A static library's members, in its order.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub members: Option<Vec<Member>>,
    /// A universal file's files, one for each architecture.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub architectures: Option<Vec<Slice>>,
}

/// A static library's member.
#[derive(Clone, Debug, Serialize)]
pub struct Member {
    /// Its name.
    pub name: String,
    /// Where it is in the library (none: a thin library's, in a file of its
    /// own).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub offset: Option<u64>,
    /// What it holds, or why it can't be read.
    #[serde(flatten)]
    pub outcome: Outcome,
}

/// One of a universal file's files.
#[derive(Clone, Debug, Serialize)]
pub struct Slice {
    /// Where it is in the universal file.
    pub offset: u64,
    /// What it holds, or why it can't be read.
    #[serde(flatten)]
    pub outcome: Outcome,
}

/// A segment of an image: a run of memory its loader maps.
#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Segment {
    /// Its name, if it has one (Mach-O's).
    #[serde(skip_serializing_if = "String::is_empty")]
    pub name: String,
    /// Where it is mapped.
    pub address: Address,
    /// Its size in memory.
    pub vm: u64,
    /// Where its bytes are in the file.
    pub file_offset: u64,
    /// How many there are.
    pub file: u64,
    /// How it is mapped.
    pub traits: Vec<&'static str>,
}

/// A section.
#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Section {
    /// Its number, by which its format's symbols refer to it: from 1.
    pub number: usize,
    /// Its name; a Mach-O section's, after its segment's (`__TEXT,__text`).
    pub name: String,
    /// Where it is loaded: a linked image's.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub address: Option<Address>,
    /// Its size in memory.
    pub vm: u64,
    /// Where its bytes are in the file (or the member).
    pub file_offset: u64,
    /// How many there are.
    pub file: u64,
    /// What it holds and how it is mapped: `read`, `write`, `execute`,
    /// `code`, `data`, `zero-fill`, `not-loaded`, `comdat`, and `linker-info`.
    pub traits: Vec<&'static str>,
    /// Its format's own flags.
    pub raw_flags: Address,
    /// An object's relocations of it, in their table's order.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub relocations: Option<Vec<Relocation>>,
}

/// A symbol.
#[derive(Clone, Debug, Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Symbol {
    /// Its name, as a source has it.
    pub name: String,
    /// Its name as linked, if that is another.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mangled: Option<String>,
    /// What it names: `function`, `data`, `thread-local`, `section`, `file`,
    /// `table`, `global`, `tag`, `debug`, or `other`.
    pub kind: &'static str,
    /// How far it is seen: `local`, `global`, `weak`, or `other`.
    pub binding: &'static str,
    /// Whether its object defines it: `defined`, `undefined`, `common`,
    /// `absolute`, `indirect` (another symbol's name), `intermediate` (in
    /// code that isn't compiled yet), or `debug`.
    pub state: &'static str,
    /// The number of the section it is in.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub section_number: Option<usize>,
    /// Where it is in that section, of an object.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub offset: Option<u64>,
    /// Its address, in an image.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub address: Option<Address>,
    /// Its size, if it is recorded.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub size: Option<u64>,
}

/// A relocation: an object's, which its linker applies, or an image's, which
/// its loader does.
#[derive(Clone, Debug, Default, Serialize)]
pub struct Relocation {
    /// What it patches, from the start of its section: an object's.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub offset: Option<u64>,
    /// What it patches: an image's.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub address: Option<Address>,
    /// Its type, as its format names it.
    #[serde(rename = "type")]
    pub kind: String,
    /// The symbol it refers to, as linked.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub symbol: Option<String>,
    /// The section it refers to, if it names one and no symbol.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub section: Option<String>,
    /// The address it refers to, if it gives one.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub target: Option<Address>,
    /// What is added to that, if it says so itself (else the bytes it
    /// patches may).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub addend: Option<i64>,
}

/// A library an image needs.
#[derive(Clone, Debug, Serialize)]
pub struct Library {
    /// Its name, as the image has it.
    pub name: String,
    /// How it is loaded: `needed`, `delay-load`, `weak`, `reexport`, `lazy`,
    /// `upward`, or `import-module`.
    pub kind: &'static str,
}

/// What an image imports.
#[derive(Clone, Debug, Serialize)]
pub struct Import {
    /// Its name.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// Its ordinal, if it is imported by that.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ordinal: Option<u32>,
    /// The library it is from, if the image says.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub library: Option<String>,
    /// Where its address goes.
    pub slot: Address,
}

/// What an image exports.
#[derive(Clone, Debug, Default, Serialize)]
pub struct Export {
    /// Its name.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// Its ordinal.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ordinal: Option<u32>,
    /// Where it is.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub address: Option<Address>,
    /// Another library's export that it stands for, if it does.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub forwarder: Option<String>,
    /// Its number among its module's functions, tables, or the like, if it
    /// has no address (WebAssembly's).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub index: Option<u32>,
}

/// What an import object imports.
#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ImportedSymbol {
    /// The library it is imported from.
    pub library: String,
    /// The symbol that code refers to it by (and with `__imp_` before it).
    pub symbol: String,
    /// What it is: `code`, `data`, `const`, or `unknown`.
    pub kind: &'static str,
    /// The name it is imported by.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub import_name: Option<String>,
    /// Where the loader looks for that first.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hint: Option<u32>,
    /// The ordinal it is imported by, if it isn't by a name.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ordinal: Option<u32>,
}

/// Says what `request`'s files hold. (One that can't be read is an answer
/// too.)
///
/// # Errors
///
/// None but [`Error::Cancelled`].
pub fn compute(session: &Session, request: &Request<'_>) -> Result<Response, Error> {
    let reader = Reader {
        session,
        parts: request.parts,
    };
    let mut files = Vec::with_capacity(request.files.len());
    for path in request.files {
        let outcome = match turbonop_member::open(path) {
            Ok(data) => reader.file(Some(path), &data, 0)?,
            Err(e) => Outcome::Unread {
                error: e.to_string(),
            },
        };
        files.push(File {
            path: path.clone(),
            outcome,
        });
    }
    Ok(Response { files })
}

/// How deep files are read in files: a universal file's, of a library's, of
/// members.
const DEEPEST: u32 = 2;

/// The most files of a universal one that are read (a damaged one's can be
/// one another's).
const MOST_ARCHITECTURES: usize = 64;

/// What reads the files.
struct Reader<'s> {
    session: &'s Session,
    parts: Parts,
}

fn text(name: &[u8]) -> String {
    String::from_utf8_lossy(name).into_owned()
}

/// It couldn't be read, by `error`.
fn unread(error: turbonop_core::Error) -> Outcome {
    let error = if error.what == turbonop_image::UNKNOWN_FORMAT {
        "not a file whose contents are told".to_string()
    } else {
        error.to_string()
    };
    Outcome::Unread { error }
}

impl Reader<'_> {
    /// What `data` holds, the file at `path` if it is one itself, `depth`
    /// files deep in it.
    fn file(&self, path: Option<&Path>, data: &[u8], depth: u32) -> Result<Outcome, Error> {
        self.session.check()?;
        if depth < DEEPEST && Archive::is_archive(data) {
            return self.library(path, data, depth);
        }
        // (A class file has a universal one's magic number.)
        if depth < DEEPEST
            && turbonop_image::BytecodeKind::of(data).is_none()
            && let Some(slices) = turbonop_macho::fat_archs(data)
        {
            return self.universal(data, &slices, depth);
        }
        let size = data.len() as u64;
        if let Ok(import) = ImportObject::parse(data) {
            return Ok(read(Contents {
                kind: "import",
                format: Some("pe"),
                arch: import.machine.name().map(str::to_string),
                size,
                import: Some(imported(&import)),
                ..Contents::default()
            }));
        }
        if LtcgObject::is_ltcg(data) {
            return Ok(read(Contents {
                kind: "intermediate",
                format: Some("pe"),
                size,
                ..Contents::default()
            }));
        }
        Ok(match AnyImage::parse(data) {
            Ok(image) => read(self.image(&image)),
            Err(e) => unread(e),
        })
    }

    fn library(&self, path: Option<&Path>, data: &[u8], depth: u32) -> Result<Outcome, Error> {
        let library = match Archive::parse(data) {
            Ok(library) => library,
            Err(e) => return Ok(unread(e)),
        };
        let mut members = Vec::new();
        for member in library.files() {
            let outcome = if library.is_thin() {
                self.thin(path, &member, depth)?
            } else {
                self.file(None, member.data, depth + 1)?
            };
            // (A text among a library's objects is a member still.)
            let outcome = match outcome {
                Outcome::Unread { .. } if AnyImage::parse(member.data).is_err_and(is_unknown) => {
                    read(Contents {
                        kind: "other",
                        size: member.data.len() as u64,
                        ..Contents::default()
                    })
                }
                outcome => outcome,
            };
            members.push(Member {
                name: text(&member.name),
                offset: (!library.is_thin()).then_some(member.data_offset),
                outcome,
            });
        }
        Ok(read(Contents {
            kind: "static-library",
            size: data.len() as u64,
            members: Some(members),
            ..Contents::default()
        }))
    }

    /// A thin library's member, in a file of its own beside the library, at
    /// `path`.
    fn thin(
        &self,
        path: Option<&Path>,
        member: &ArchiveMember<'_>,
        depth: u32,
    ) -> Result<Outcome, Error> {
        let Some(library) = path.and_then(Path::to_str) else {
            let error = "a thin library's, whose file isn't known".to_string();
            return Ok(Outcome::Unread { error });
        };
        let file = Archive::thin_member_path(library, &member.name);
        match turbonop_member::open(&file) {
            Ok(data) => self.file(Some(Path::new(&file)), &data, depth + 1),
            Err(e) => Ok(Outcome::Unread {
                error: format!("{file}: {e}"),
            }),
        }
    }

    fn universal(
        &self,
        data: &[u8],
        slices: &[turbonop_macho::FatArch],
        depth: u32,
    ) -> Result<Outcome, Error> {
        let mut architectures = Vec::new();
        for slice in slices.iter().take(MOST_ARCHITECTURES) {
            let start = usize::try_from(slice.offset).ok();
            let bytes = start.and_then(|start| {
                let end = start.checked_add(usize::try_from(slice.size).ok()?)?;
                data.get(start..end)
            });
            let outcome = match bytes {
                Some(bytes) => self.file(None, bytes, depth + 1)?,
                None => Outcome::Unread {
                    error: "past the end of the file".to_string(),
                },
            };
            architectures.push(Slice {
                offset: slice.offset,
                outcome,
            });
        }
        Ok(read(Contents {
            kind: "universal",
            format: Some("macho"),
            size: data.len() as u64,
            architectures: Some(architectures),
            ..Contents::default()
        }))
    }

    /// What an image, or an object, holds.
    fn image(&self, image: &AnyImage<'_>) -> Contents {
        let kind = match image.kind() {
            FileType::Linked => "image",
            FileType::Object => "object",
            FileType::Dump => "dump",
            FileType::Debug => "debug",
        };
        let is_object = image.kind() == FileType::Object;
        let mut out = Contents {
            kind,
            format: Some(format_word(image.format())),
            arch: Some(image.arch().name().to_string()),
            size: image.data().len() as u64,
            preferred_base: (!is_object && image.image_base() != 0)
                .then(|| Address(image.image_base())),
            entry_address: image.entry().map(|a| Address(image.shown_address(a))),
            ..Contents::default()
        };
        let parts = self.parts;
        if parts.sections || (parts.relocations && is_object) {
            out.sections = Some(sections(image));
        }
        if is_object {
            object::fill(image, parts, &mut out);
            return out;
        }
        // (A PE image's are its sections, which the model says already.)
        let segments = image.segments();
        if parts.sections && image.pe().is_none() && !segments.is_empty() {
            out.segments = Some(segments.iter().map(|s| segment(image, s)).collect());
        }
        if parts.symbols {
            out.symbols = Some(symbols(image));
        }
        if parts.relocations {
            out.relocations = Some(relocations(image));
        }
        if parts.imports {
            out.libraries = Some(libraries(image));
            out.imports = Some(imports(image));
        }
        if parts.exports {
            out.exports = Some(exports(image));
        }
        out
    }
}

#[allow(clippy::needless_pass_by_value)] // (as `is_err_and` gives it)
fn is_unknown(error: turbonop_core::Error) -> bool {
    error.what == turbonop_image::UNKNOWN_FORMAT
}

fn read(contents: Contents) -> Outcome {
    Outcome::Read(Box::new(contents))
}

fn imported(import: &ImportObject<'_>) -> ImportedSymbol {
    let number = u32::from(import.ordinal_or_hint);
    let by_ordinal = import.name_type == ImportNameType::Ordinal;
    ImportedSymbol {
        library: text(import.dll),
        symbol: text(import.symbol),
        kind: match import.kind {
            ImportType::Code => "code",
            ImportType::Data => "data",
            ImportType::Const => "const",
            ImportType::Unknown(_) => "unknown",
        },
        import_name: import.import_name().map(text),
        hint: (!by_ordinal).then_some(number),
        ordinal: by_ordinal.then_some(number),
    }
}

/// The names of what `flags` say.
fn traits(flags: SectionFlags) -> Vec<&'static str> {
    [
        (SectionFlags::READ, "read"),
        (SectionFlags::WRITE, "write"),
        (SectionFlags::EXECUTE, "execute"),
        (SectionFlags::CODE, "code"),
        (SectionFlags::DATA, "data"),
        (SectionFlags::ZERO_FILL, "zero-fill"),
        (SectionFlags::NOT_LOADED, "not-loaded"),
        (SectionFlags::COMDAT, "comdat"),
        (SectionFlags::LINKER_INFO, "linker-info"),
    ]
    .into_iter()
    .filter_map(|(flag, name)| flags.contains(flag).then_some(name))
    .collect()
}

fn segment(image: &AnyImage<'_>, s: &turbonop_image::Segment<'_>) -> Segment {
    Segment {
        name: text(s.name),
        address: Address(image.shown_address(s.address)),
        vm: s.vm_size,
        file_offset: s.file_offset,
        file: s.file_size,
        traits: traits(s.flags),
    }
}

/// A section's name, with its segment's.
fn section_name(s: &turbonop_image::Section<'_>) -> String {
    if s.segment.is_empty() {
        text(s.name)
    } else {
        format!("{},{}", text(s.segment), text(s.name))
    }
}

fn sections(image: &AnyImage<'_>) -> Vec<Section> {
    let is_object = image.kind() == FileType::Object;
    let one = |s: &turbonop_image::Section<'_>| Section {
        number: s.index.saturating_add(1),
        name: section_name(s),
        // (Where an object's are is ours to say, not its own.)
        address: (!is_object && !s.flags.contains(SectionFlags::NOT_LOADED))
            .then(|| Address(image.shown_address(s.address))),
        vm: s.vm_size,
        file_offset: s.file_offset,
        file: s.file_size,
        traits: traits(s.flags),
        raw_flags: Address(u64::from(s.raw_flags)),
        relocations: None,
    };
    image.sections().iter().map(one).collect()
}

/// `name` as a source has it, and as it is, if that is another.
fn names(demangler: &mut Demangler, name: &[u8], prefix: &str) -> (String, Option<String>) {
    let linked = text(name);
    let source = demangler.source_name(&linked, turbonop_demangle::msvc::flags::NO_PTR64, prefix);
    let mangled = (source != linked).then_some(linked);
    (source, mangled)
}

/// A linked image's.
fn symbols(image: &AnyImage<'_>) -> Vec<Symbol> {
    let mut demangler = Demangler::new();
    let all = image.symbols();
    let mut out = Vec::with_capacity(all.len());
    for s in all {
        let (name, mangled) = names(&mut demangler, s.name, image.symbol_prefix());
        let within = |t: &&turbonop_image::Section<'_>| {
            t.contains(s.address) && !t.flags.contains(SectionFlags::NOT_LOADED)
        };
        out.push(Symbol {
            name,
            mangled,
            kind: match s.kind {
                turbonop_image::SymbolKind::Function => "function",
                turbonop_image::SymbolKind::Data => "data",
                _ => "other",
            },
            binding: if s.global { "global" } else { "local" },
            state: "defined",
            section_number: image.sections().iter().find(within).map(|t| t.index + 1),
            offset: None,
            address: Some(Address(image.shown_address(s.address))),
            size: s.size.filter(|_| s.size_recorded),
        });
    }
    out
}

fn relocations(image: &AnyImage<'_>) -> Vec<Relocation> {
    let all = turbonop_size::relocations::relocations(image);
    let one = |r: turbonop_size::relocations::Relocation| Relocation {
        address: Some(Address(image.shown_address(r.addr))),
        kind: r.kind,
        symbol: r.symbol,
        target: r.target.map(|a| Address(image.shown_address(a))),
        ..Relocation::default()
    };
    all.list.into_iter().map(one).collect()
}

fn libraries(image: &AnyImage<'_>) -> Vec<Library> {
    use turbonop_image::LibraryKind;
    let one = |l: turbonop_image::Library<'_>| Library {
        name: text(l.name),
        kind: match l.kind {
            LibraryKind::Needed => "needed",
            LibraryKind::DelayLoad => "delay-load",
            LibraryKind::Weak => "weak",
            LibraryKind::Reexport => "reexport",
            LibraryKind::Lazy => "lazy",
            LibraryKind::Upward => "upward",
            LibraryKind::ImportModule => "import-module",
        },
    };
    image.libraries().into_iter().map(one).collect()
}

fn imports(image: &AnyImage<'_>) -> Vec<Import> {
    let one = |i: turbonop_image::ImportSlot<'_>| {
        let (name, ordinal) = match i.imported {
            Imported::Name(name) => (Some(text(name)), None),
            Imported::Ordinal(ordinal) => (None, Some(u32::from(ordinal))),
            _ => (None, None),
        };
        Import {
            name,
            ordinal,
            library: i.library.map(text),
            slot: Address(image.shown_address(i.address)),
        }
    };
    image.import_slots().into_iter().map(one).collect()
}

fn exports(image: &AnyImage<'_>) -> Vec<Export> {
    let libraries = image.libraries();
    let one = |e: turbonop_image::Export<'_>| {
        let out = Export {
            name: e.name.as_deref().map(text),
            ordinal: e.ordinal,
            ..Export::default()
        };
        match e.target {
            ExportTarget::Address(a) => Export {
                address: Some(Address(image.shown_address(a))),
                ..out
            },
            ExportTarget::Forwarder(to) => Export {
                forwarder: Some(text(to)),
                ..out
            },
            ExportTarget::Reexport { library, name } => {
                let from = usize::try_from(library)
                    .ok()
                    .and_then(|n| libraries.get(n.checked_sub(1)?));
                let from = from.map_or_else(|| format!("#{library}"), |l| text(l.name));
                Export {
                    forwarder: Some(format!("{from}!{}", text(&name))),
                    ..out
                }
            }
            ExportTarget::Index(index) => Export {
                index: Some(index),
                ..out
            },
        }
    };
    image.exports().into_iter().map(one).collect()
}

fn binding_word(binding: Binding) -> &'static str {
    match binding {
        Binding::Local => "local",
        Binding::Global => "global",
        Binding::Weak => "weak",
        Binding::Other(_) => "other",
    }
}

fn state_word(definition: Definition) -> &'static str {
    match definition {
        Definition::Undefined => "undefined",
        Definition::Section(_) => "defined",
        Definition::Absolute => "absolute",
        Definition::Common { .. } => "common",
        Definition::Debug => "debug",
        Definition::Indirect => "indirect",
        Definition::Intermediate => "intermediate",
    }
}

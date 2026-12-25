//! What one file says: its dynamic section, and the C library a program is
//! of.

use super::symbols::{Symbols, symbols};
use super::*;

/// An object's dynamic strings: its needed libraries, rpath, runpath.
#[derive(Clone, Default)]
pub(super) struct Dynamic {
    pub(super) needed: Vec<String>,
    pub(super) rpath: Vec<String>,
    pub(super) runpath: Vec<String>,
    pub(super) interp: Option<String>,
    pub(super) soname: Option<String>,
    /// `DT_FILTER` and `DT_AUXILIARY`: the libraries it stands for.
    pub(super) filters: Vec<String>,
    pub(super) auxiliaries: Vec<String>,
    /// `DT_AUDIT` and `DT_DEPAUDIT`.
    pub(super) audits: Vec<String>,
    /// Whether the default directories aren't searched for what it needs
    /// (`DF_1_NODEFLIB`).
    pub(super) no_defaults: bool,
}

/// What the search reads of an ELF file, each when first asked for.
#[derive(Default)]
pub(crate) struct File {
    pub(super) links: OnceCell<Links>,
    pub(super) symbols: OnceCell<Symbols>,
}

/// What an ELF file loads, and how.
#[derive(Default)]
pub(super) struct Links {
    pub(super) dynamic: Dynamic,
    /// Whether it is an executable (not a shared library).
    pub(super) executable: bool,
}

impl Links {
    pub(super) fn read(image: Option<&AnyImage<'_>>) -> Links {
        let Some(image) = image else {
            return Links::default();
        };
        let (Some(elf), elf_image) = (image.elf(), image.elf_image()) else {
            return Links::default();
        };
        Links {
            dynamic: dynamic(image, elf_image),
            executable: elf.header().kind == FileType::Executable
                || elf_image
                    .is_some_and(|i| i.segments().iter().any(|s| s.kind == SegmentType::INTERP)),
        }
    }
}

/// `image`'s dynamic strings (`elf_image`: it as an image, unless it is an
/// object, which has no dynamic section or segments).
pub(super) fn dynamic(image: &AnyImage<'_>, elf_image: Option<&ImageFile<'_>>) -> Dynamic {
    let Some(elf_image) = elf_image else {
        return Dynamic::default();
    };
    let entries = elf_image.dynamic();
    let string = |offset: u64| -> String {
        String::from_utf8_lossy(
            elf_image
                .dynamic_string(&entries, offset)
                .unwrap_or_default(),
        )
        .into_owned()
    };
    let list = |tag: DynamicTag| -> Vec<String> {
        entries
            .iter()
            .filter(|d| d.tag == tag)
            .map(|d| string(d.value))
            // (Nothing at all is no path; an empty entry of one is the
            // current directory.)
            .filter(|s| !s.is_empty())
            .flat_map(|s| s.split(':').map(str::to_string).collect::<Vec<_>>())
            .take(MAX_DIRS)
            .collect()
    };
    let names = |tag: DynamicTag| -> Vec<String> {
        entries
            .iter()
            .filter(|d| d.tag == tag)
            .map(|d| string(d.value))
            .filter(|s| !s.is_empty())
            .take(MAX_DIRS)
            .collect()
    };
    let flags_1 = entries
        .iter()
        .find(|d| d.tag == DynamicTag::FLAGS_1)
        .map_or(0, |d| d.value);
    let interp = elf_image
        .segments()
        .iter()
        .find(|s| s.kind == SegmentType::INTERP)
        .and_then(|s| {
            let start = usize::try_from(s.offset).ok()?;
            let end = start.checked_add(usize::try_from(s.filesz).ok()?)?;
            let bytes = elf_image.data().get(start..end)?;
            let path = bytes.split(|&b| b == 0).next()?;
            (!path.is_empty()).then(|| String::from_utf8_lossy(path).into_owned())
        });
    Dynamic {
        needed: image
            .libraries()
            .into_iter()
            .map(|l| String::from_utf8_lossy(l.name).into_owned())
            .take(1 << 16)
            .collect(),
        rpath: list(DynamicTag::RPATH),
        runpath: list(DynamicTag::RUNPATH),
        interp,
        soname: names(DynamicTag::SONAME).into_iter().next(),
        filters: names(DynamicTag::FILTER),
        auxiliaries: names(DynamicTag::AUXILIARY),
        audits: [DynamicTag::AUDIT, DynamicTag::DEPAUDIT]
            .into_iter()
            .flat_map(list)
            .filter(|n| !n.is_empty())
            .collect(),
        no_defaults: flags_1 & dynamic_flags_1::NODEFLIB != 0,
    }
}

/// What module `m` loads, if it was read (read now, if it wasn't yet).
pub(super) fn file<'c>(ctx: &'c Ctx<'_>, m: usize) -> Option<&'c Links> {
    let loaded = ctx.loaded.get(m)?.as_ref()?;
    match &loaded.file {
        ModuleFile::Elf(f) => Some(f.links.get_or_init(|| Links::read(loaded.image().as_ref()))),
        ModuleFile::Pe | ModuleFile::MachO(_) | ModuleFile::Wasm => None,
    }
}

/// A module's dynamic symbols (read now, if they weren't yet).
pub(super) fn symbols_of(loaded: &Loaded) -> Option<&Symbols> {
    match &loaded.file {
        ModuleFile::Elf(f) => Some(f.symbols.get_or_init(|| {
            let image = loaded.image();
            match image.as_ref().and_then(|i| Some((i.elf()?, i.elf_image()))) {
                Some((elf, elf_image)) => symbols(elf, elf_image),
                None => Symbols::default(),
            }
        })),
        ModuleFile::Pe | ModuleFile::MachO(_) | ModuleFile::Wasm => None,
    }
}

/// Whether module `m` is an executable (not a shared library).
pub(crate) fn is_executable(ctx: &Ctx<'_>, m: usize) -> bool {
    match ctx.format {
        Format::Elf => file(ctx, m).is_some_and(|f| f.executable),
        Format::MachO => crate::macho::is_executable(ctx, m),
        Format::Pe => true,
        // (A WASI command, by its _start.)
        Format::Wasm => crate::wasm::is_command(ctx, m),
        // (Not loaded.)
        Format::Coff | Format::Bytecode(_) | Format::Bitcode => false,
    }
}

/// The C library an ELF image's process has, by its loader's rules.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum CLibrary {
    /// GNU's, and its version, by the newest `libc.so.6` found defines.
    Glibc(Option<(u32, u32)>),
    Musl,
    /// Android's.
    Bionic,
    /// Another, or none that it names.
    Other,
}

/// The version `GLIBC_2.x` names (`GLIBC_2.2.5`: 2.2).
pub(crate) fn glibc_version(name: &[u8]) -> Option<(u32, u32)> {
    let text = std::str::from_utf8(name).ok()?.strip_prefix("GLIBC_")?;
    let mut parts = text.split('.');
    Some((parts.next()?.parse().ok()?, parts.next()?.parse().ok()?))
}

/// The process's C library: by the program's loader's name, or (a
/// library's) the C library it needs.
pub(crate) fn c_library(ctx: &Ctx<'_>) -> CLibrary {
    let last = |p: &str| p.rsplit('/').next().unwrap_or(p).to_string();
    let glibc = || {
        let version = ctx
            .loaded
            .iter()
            .flatten()
            .filter_map(|l| {
                let image = l.image()?;
                let image = image.elf_image()?;
                (soname(image)? == b"libc.so.6").then(|| {
                    image
                        .version_definitions()
                        .iter()
                        .filter_map(|d| glibc_version(d.name))
                        .max()
                })?
            })
            .max();
        CLibrary::Glibc(version)
    };
    let program = ctx.elf.program.as_ref().map(|p| &p.dynamic);
    let root = file(ctx, 0).map(|f| &f.dynamic);
    let interpreter = root
        .and_then(|d| d.interp.as_deref())
        .or_else(|| program?.interp.as_deref());
    if let Some(interpreter) = interpreter {
        let name = last(interpreter);
        return if name.starts_with("ld-musl-") {
            CLibrary::Musl
        } else if interpreter.contains("/system/bin/linker") {
            CLibrary::Bionic
        } else if name.starts_with("ld-linux")
            || name.starts_with("ld64.so")
            || name.starts_with("ld.so.1")
        {
            glibc()
        } else {
            CLibrary::Other
        };
    }
    // (Android's tools leave a note of theirs in what they link.)
    let root = ctx.loaded.first().and_then(|l| l.as_ref()?.image());
    if let Some(root) = root.as_ref().and_then(|i| i.elf_image())
        && root
            .segments()
            .iter()
            .filter(|s| s.kind == SegmentType::NOTE)
            .filter_map(|s| root.segment_data(s))
            .flat_map(|d| root.elf().notes_in(d))
            .any(|n| n.name == b"Android")
    {
        return CLibrary::Bionic;
    }
    let needs = |test: fn(&str) -> bool| {
        (0..ctx.graph.modules.len())
            .filter_map(|m| file(ctx, m))
            .any(|f| f.dynamic.needed.iter().any(|n| test(n)))
    };
    if needs(|n| n == "libc.so.6") {
        glibc()
    } else if needs(|n| n.starts_with("libc.musl-")) {
        CLibrary::Musl
    } else {
        CLibrary::Other
    }
}

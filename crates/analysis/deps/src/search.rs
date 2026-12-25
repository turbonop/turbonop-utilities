//! Files: what one is (format, architecture), finding a name in a
//! directory (case aside, for Windows names on any host), and opening a
//! candidate only if the root could load it.

use std::collections::HashMap;
use std::ops::Range;
use std::path::{Path, PathBuf};
use turbonop_coff::Machine;
use turbonop_elf::header_flags;

use turbonop_image::{AnyImage, Format, ImageView};
use turbonop_macho::{CpuSubtype, CpuType};
use turbonop_mmap::Mmap;

use crate::Loaded;
use crate::macho::architecture::{Process, process, rank};

/// An image's architecture: its name, and what must match to load it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Arch {
    pub name: String,
    key: Key,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Key {
    /// A PE machine; hybrid (ARM64EC, ARM64X: loadable by x64 and ARM64
    /// processes both).
    Pe { machine: Machine, hybrid: bool },
    Elf {
        wide: bool,
        machine: turbonop_elf::Machine,
        big: bool,
        /// Its header's (`e_flags`): what glibc compares on some machines.
        flags: u32,
    },
    MachO {
        cputype: CpuType,
        cpusubtype: CpuSubtype,
        /// The process that it is the program of.
        process: Process,
    },
    /// WebAssembly: 64-bit memory or 32-bit.
    Wasm { memory64: bool },
}

impl Arch {
    /// A PE process's, of `machine`.
    pub(crate) fn pe(machine: Machine) -> Self {
        Self {
            name: machine.short_name().to_string(),
            key: Key::Pe {
                machine,
                hybrid: false,
            },
        }
    }

    /// A PE image's machine.
    pub(crate) fn pe_machine(&self) -> Option<Machine> {
        match self.key {
            Key::Pe { machine, .. } => Some(machine),
            _ => None,
        }
    }

    /// Whether it is a big-endian ELF image's.
    pub(crate) fn big_endian(&self) -> bool {
        matches!(self.key, Key::Elf { big: true, .. })
    }

    /// Whether an image of `self` can be loaded by a process of `root`.
    pub(crate) fn loads_in(&self, root: &Arch) -> bool {
        match (self.key, root.key) {
            (Key::Pe { machine: a, hybrid }, Key::Pe { machine: b, .. }) => {
                a == b
                    || (hybrid
                        && matches!(b, Machine::AMD64 | Machine::ARM64)
                        && matches!(
                            a,
                            Machine::AMD64 | Machine::ARM64 | Machine::ARM64EC | Machine::ARM64X
                        ))
            }
            (Key::MachO { .. }, Key::MachO { .. }) => self
                .cputype()
                .is_some_and(|image| root.macho_rank(image).is_some()),
            (
                Key::Elf {
                    wide, machine, big, ..
                },
                Key::Elf {
                    wide: root_wide,
                    machine: root_machine,
                    big: root_big,
                    ..
                },
            ) => (wide, machine, big) == (root_wide, root_machine, root_big),
            (a, b) => a == b,
        }
    }

    /// How an ELF image of `self` differs from what glibc's process of
    /// `root`'s loads, where its loader passes one over that does: by its
    /// ABI, of the same machine.
    pub(crate) fn other_abi(&self, root: &Arch) -> Option<&'static str> {
        let (Key::Elf { machine, flags, .. }, Key::Elf { flags: own, .. }) = (self.key, root.key)
        else {
            return None;
        };
        let differs = |bits: u32| (flags ^ own) & bits != 0;
        match machine {
            turbonop_elf::Machine::RISCV if differs(header_flags::RISCV_FLOAT_ABI) => {
                Some(header_flags::riscv_float_abi(flags))
            }
            turbonop_elf::Machine::MIPS if differs(header_flags::MIPS_ABI2) => {
                Some(if flags & header_flags::MIPS_ABI2 != 0 {
                    "N32"
                } else {
                    "O32"
                })
            }
            turbonop_elf::Machine::MIPS if differs(header_flags::MIPS_NAN2008) => {
                Some(if flags & header_flags::MIPS_NAN2008 != 0 {
                    "2008's NaNs"
                } else {
                    "old NaNs"
                })
            }
            turbonop_elf::Machine::MIPS if flags & header_flags::MIPS_FP64 != 0 => Some("FP64"),
            _ => None,
        }
    }

    /// An ELF image's machine.
    pub(crate) fn elf_machine(&self) -> Option<turbonop_elf::Machine> {
        match self.key {
            Key::Elf { machine, .. } => Some(machine),
            _ => None,
        }
    }

    /// How well a Mach-O image of the processor `image` does for this one's
    /// process (0 is best); none, if it doesn't load it.
    fn macho_rank(&self, image: (CpuType, CpuSubtype)) -> Option<u8> {
        match self.key {
            Key::MachO {
                cputype,
                cpusubtype,
                process,
            } => rank(process, (cputype, cpusubtype), image),
            _ => None,
        }
    }

    /// Whether this is a 32-bit image (PE: x86, ARM32).
    pub fn pe_32_bit(&self) -> Option<Machine> {
        match self.key {
            Key::Pe { machine, .. }
                if matches!(
                    machine,
                    Machine::I386 | Machine::ARM | Machine::THUMB | Machine::ARMNT
                ) =>
            {
                Some(machine)
            }
            _ => None,
        }
    }

    /// Whether this is a 64-bit ELF image.
    pub fn elf_wide(&self) -> Option<bool> {
        match self.key {
            Key::Elf { wide, .. } => Some(wide),
            _ => None,
        }
    }

    /// The Mach-O CPU type and subtype.
    pub fn cputype(&self) -> Option<(CpuType, CpuSubtype)> {
        match self.key {
            Key::MachO {
                cputype,
                cpusubtype,
                ..
            } => Some((cputype, cpusubtype)),
            _ => None,
        }
    }
}

/// An image identified: its format and architecture, and where it is in
/// its file (a universal file's slice).
pub(crate) struct Identified {
    pub format: Format,
    pub arch: Option<Arch>,
    pub range: Range<usize>,
}

/// The image in `data` (a universal Mach-O file's: the one that `process`
/// takes, or without one, that `slice` chooses), identified, by one parse. `None` if it is no
/// image deps reads: not PE, ELF, Mach-O, or WebAssembly (a COFF object, a
/// WebAssembly object, which nothing loads).
pub(crate) fn identify(
    data: &[u8],
    process: Option<&Arch>,
    slice: turbonop_macho::SliceChoice,
) -> Option<Identified> {
    if let Some(archs) = turbonop_macho::fat_archs(data) {
        let pick = match process {
            Some(process) => {
                let ranked = archs.iter().filter_map(|a| {
                    let rank = process.macho_rank((a.cputype, a.cpusubtype))?;
                    Some((rank, a))
                });
                // (The first of the best.)
                *ranked.min_by_key(|(rank, _)| *rank)?.1
            }
            None => turbonop_macho::fat_slice(data, slice)?.0,
        };
        let start = usize::try_from(pick.offset).ok()?;
        let end = start.checked_add(usize::try_from(pick.size).ok()?)?;
        // (A slice that isn't an image is a Mach-O file that loads
        // nothing.)
        let arch = match AnyImage::parse(data.get(start..end)?) {
            Ok(image @ (AnyImage::MachO(_) | AnyImage::MachOObject(_))) => arch_of(&image),
            Ok(
                AnyImage::Pe(_)
                | AnyImage::CoffObject(_)
                | AnyImage::Elf(_)
                | AnyImage::ElfObject(_)
                | AnyImage::Wasm(_)
                | AnyImage::Bytecode(_)
                | AnyImage::Bitcode(_)
                | AnyImage::StaticLibrary(_),
            )
            | Err(_) => None,
        };
        return Some(Identified {
            format: Format::MachO,
            arch,
            range: start..end,
        });
    }
    let image = AnyImage::parse(data).ok()?;
    match image.format() {
        // (What is linked, not loaded.)
        _ if image.static_library().is_some() => return None,
        Format::Pe | Format::Elf | Format::MachO | Format::Bytecode(_) => {}
        // (A module, not a relocatable object, which nothing loads.)
        Format::Wasm if image.kind() != turbonop_image::FileType::Object => {}
        Format::Wasm | Format::Coff | Format::Bitcode => return None,
    }
    Some(Identified {
        format: image.format(),
        arch: arch_of(&image),
        range: 0..data.len(),
    })
}

/// The architecture of `image`.
fn arch_of(image: &AnyImage<'_>) -> Option<Arch> {
    match image.format() {
        Format::Pe | Format::Coff => {
            // (A .NET image compiled for another system says its own machine
            // with the system's number in it.)
            let (machine, _) = image.coff()?.machine().of_dotnet();
            Some(Arch {
                name: machine.short_name().to_string(),
                key: Key::Pe {
                    machine,
                    hybrid: image.hybrid().is_some(),
                },
            })
        }
        Format::Elf => {
            let h = image.elf()?.header();
            Some(Arch {
                name: image.arch().name().to_string(),
                key: Key::Elf {
                    wide: h.class == turbonop_elf::Class::Elf64,
                    machine: h.machine,
                    big: h.endian == turbonop_core::Endian::Big,
                    flags: h.flags,
                },
            })
        }
        Format::MachO => {
            let h = image.macho()?.header();
            Some(Arch {
                name: h.cputype.arch_name(h.cpusubtype),
                key: Key::MachO {
                    cputype: h.cputype,
                    cpusubtype: h.cpusubtype,
                    process: process(image.macho_image()),
                },
            })
        }
        Format::Wasm => {
            let memory64 = image.arch() == turbonop_core::Arch::Wasm64;
            Some(Arch {
                name: if memory64 { "wasm64" } else { "wasm32" }.to_string(),
                key: Key::Wasm { memory64 },
            })
        }
        Format::Bytecode(_) | Format::Bitcode => None,
    }
}

/// This host's system root for `format`'s images: the Windows directory on
/// Windows (for PE), `/` on Linux (ELF) and macOS (Mach-O).
pub(crate) fn host_sysroot(format: Format) -> Option<PathBuf> {
    let root = match format {
        Format::Pe if cfg!(windows) => std::env::var_os("SystemRoot")
            .map_or_else(|| PathBuf::from("C:\\Windows"), PathBuf::from),
        Format::Elf if cfg!(any(target_os = "linux", target_os = "android")) => PathBuf::from("/"),
        Format::MachO if cfg!(target_os = "macos") => PathBuf::from("/"),
        // (Another host's, or no system's: COFF objects aren't loaded.)
        Format::Pe
        | Format::Coff
        | Format::Elf
        | Format::MachO
        | Format::Wasm
        | Format::Bytecode(_)
        | Format::Bitcode => return None,
    };
    root.is_dir().then_some(root)
}

/// Why a candidate wasn't taken.
pub(crate) enum Reject {
    /// No such file.
    Absent,
    /// For another architecture.
    WrongArch(String),
    /// It couldn't be read.
    Unreadable(String),
    /// It isn't an image, or not one of the root's format: a loader that
    /// opens it stops there.
    NotAnImage(String),
}

/// Finding and opening files.
pub(crate) struct Search {
    format: Format,
    /// The root's architecture.
    pub arch: Option<Arch>,
    /// A universal file's image to read, where the root's architecture
    /// doesn't say (it isn't a Mach-O image).
    pub slice: turbonop_macho::SliceChoice,
    /// Directories listed (for names whose case differs), by path: their
    /// entries by lower-case name.
    listings: HashMap<PathBuf, HashMap<String, String>>,
}

/// The most entries of a directory listed.
const MAX_LISTED: usize = 1 << 16;

impl Search {
    pub fn new(format: Format, arch: Option<Arch>, slice: turbonop_macho::SliceChoice) -> Self {
        Self {
            format,
            arch,
            slice,
            listings: HashMap::new(),
        }
    }

    /// The path of `name` in `dir`: as named, or (for PE, whose names are
    /// any case) the entry whose name it is, case aside.
    pub fn in_dir(&mut self, dir: &Path, name: &str) -> PathBuf {
        // (A PE name may be of a directory of `dir`'s: `x\\y.dll`.)
        let name = &if self.format == Format::Pe && !cfg!(windows) {
            name.replace('\\', "/")
        } else {
            name.to_string()
        };
        let exact = dir.join(name);
        if self.format != Format::Pe || cfg!(windows) || exact.exists() {
            return exact;
        }
        if let Some((parent, last)) = name.rsplit_once('/') {
            let parent = self.in_dir(dir, parent);
            return self.in_dir(&parent, last);
        }
        let listing = self.listings.entry(dir.to_path_buf()).or_insert_with(|| {
            let mut out = HashMap::new();
            if let Ok(rd) = std::fs::read_dir(dir) {
                for e in rd.flatten().take(MAX_LISTED) {
                    let n = e.file_name().to_string_lossy().into_owned();
                    out.insert(n.to_lowercase(), n);
                }
            }
            out
        });
        match listing.get(&name.to_lowercase()) {
            Some(real) => dir.join(real),
            None => exact,
        }
    }

    /// The image at `path`, if the root could load it.
    pub fn open(&self, path: &Path) -> Result<Loaded, Reject> {
        self.open_if(path, |_| false)
    }

    /// The same, or a .NET assembly for any processor.
    pub fn open_assembly(&self, path: &Path) -> Result<Loaded, Reject> {
        self.open_if(path, |loaded| {
            let image = loaded.image();
            let pe = image.as_ref().and_then(|i| i.pe());
            pe.is_some_and(crate::dotnet::is_for_any_processor)
        })
    }

    /// The image at `path`, if the root could load it, or `anyway` says so.
    fn open_if(&self, path: &Path, anyway: fn(&Loaded) -> bool) -> Result<Loaded, Reject> {
        let path = &normalize(path);
        if !turbonop_mmap::is_local_path(path) {
            return Err(Reject::Absent);
        }
        // (A directory is there, and is no image; a pipe or a device isn't
        // opened.)
        let member = turbonop_member::split(path).is_some();
        match std::fs::metadata(path) {
            _ if member => {}
            Ok(m) if m.is_file() => {}
            Ok(m) if m.is_dir() => return Err(Reject::NotAnImage("a directory".into())),
            Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => {
                return Err(Reject::Unreadable(e.to_string()));
            }
            Ok(_) | Err(_) => return Err(Reject::Absent),
        }
        let map = match member {
            true => match turbonop_member::open(path) {
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Err(Reject::Absent),
                opened => opened,
            },
            false => Mmap::open_named(path),
        };
        let map = map.map_err(|e| Reject::Unreadable(e.to_string()))?;
        let Some(identified) = identify(&map, self.arch.as_ref(), self.slice) else {
            // (A universal file without an image the root takes.)
            if let Some(archs) = turbonop_macho::fat_archs(&map) {
                let mut names: Vec<String> = Vec::new();
                for a in &archs {
                    let name = a.cputype.arch_name(a.cpusubtype);
                    if !names.contains(&name) {
                        names.push(name);
                    }
                }
                return Err(Reject::WrongArch(names.join(" and ")));
            }
            return Err(Reject::NotAnImage(format!(
                "not a {} image",
                self.format.name()
            )));
        };
        if identified.format != self.format {
            return Err(Reject::NotAnImage(format!(
                "a {} image, not {}",
                identified.format.name(),
                self.format.name()
            )));
        }
        let loaded = Loaded::new(map, identified.range, identified.format, identified.arch);
        match (&loaded.arch, &self.arch) {
            (Some(a), Some(root)) if !a.loads_in(root) && !anyway(&loaded) => {
                Err(Reject::WrongArch(a.name.clone()))
            }
            _ => Ok(loaded),
        }
    }
}

/// `path`, its symbolic links followed as in a system whose root is `root`:
/// an absolute link in it is from there, not from this machine's. (A path
/// not under it, or without links, is as it was.)
pub(crate) fn follow_links(path: &Path, root: &Path) -> PathBuf {
    /// The most links followed (a loop's end).
    const MAX_LINKS: usize = 40;
    let path = normalize(path);
    let root = normalize(root);
    let Ok(inside) = path.strip_prefix(&root) else {
        return path;
    };
    let mut rest: Vec<std::ffi::OsString> = parts(inside);
    rest.reverse();
    let mut at = root.clone();
    let mut links = 0;
    while let Some(part) = rest.pop() {
        if part == ".." {
            if at != root {
                at.pop();
            }
            continue;
        }
        let next = at.join(&part);
        let target = std::fs::symlink_metadata(&next)
            .ok()
            .filter(std::fs::Metadata::is_symlink)
            .and_then(|_| std::fs::read_link(&next).ok());
        let Some(target) = target else {
            at = next;
            continue;
        };
        links += 1;
        if links > MAX_LINKS {
            return path;
        }
        if target.has_root() {
            at.clone_from(&root);
        }
        rest.extend(parts(&target).into_iter().rev());
    }
    at
}

/// The names in `path`, and its `..`s.
fn parts(path: &Path) -> Vec<std::ffi::OsString> {
    use std::path::Component;
    path.components()
        .filter_map(|c| match c {
            Component::Normal(n) => Some(n.to_os_string()),
            Component::ParentDir => Some("..".into()),
            Component::Prefix(_) | Component::RootDir | Component::CurDir => None,
        })
        .collect()
}

/// `path` with `.` and `dir/..` taken out (lexically: as a loader joins
/// names, not following links).
pub(crate) fn normalize(path: &Path) -> PathBuf {
    use std::path::Component;
    let mut out = PathBuf::new();
    for c in path.components() {
        match c {
            Component::CurDir => {}
            Component::ParentDir => match out.components().next_back() {
                Some(Component::Normal(_)) => {
                    out.pop();
                }
                // (The root's parent is the root.)
                Some(Component::RootDir | Component::Prefix(_)) => {}
                _ => out.push(".."),
            },
            other => out.push(other.as_os_str()),
        }
    }
    if out.as_os_str().is_empty() {
        out.push(".");
    }
    out
}

/// Whether `name` is a file's in a directory searched, or of one below it
/// (`x\\y.dll`): no path from a root, a drive, a server, or out of the
/// directory, and no stream. (What a PE import names.)
pub(crate) fn is_relative_name(name: &str) -> bool {
    !name.contains([':', '\0'])
        && name
            .split(['/', '\\'])
            .all(|part| !matches!(part, "" | "." | ".."))
}

/// The directory `path` is in.
pub(crate) fn directory_of(path: &Path) -> PathBuf {
    path.parent()
        .map(Path::to_path_buf)
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| PathBuf::from("."))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalized() {
        let n = |p: &str| normalize(Path::new(p)).to_string_lossy().replace('\\', "/");
        assert_eq!(n("a/lib/../libb/x.so"), "a/libb/x.so");
        assert_eq!(n("./a/./b"), "a/b");
        assert_eq!(n("../x"), "../x");
        assert_eq!(n("a/../../x"), "../x");
        assert_eq!(n("/usr/lib/../lib64/y"), "/usr/lib64/y");
        assert_eq!(n("/.."), "/");
        assert_eq!(n("."), ".");
        assert_eq!(n(""), ".");
    }

    #[test]
    fn relative_names() {
        for good in ["kernel32.dll", "a b.dll", "x", "a/b.dll", "a\\b.dll", "x."] {
            assert!(is_relative_name(good), "{good}");
        }
        for bad in [
            "",
            ".",
            "..",
            "a//b.dll",
            "/b.dll",
            "a\\..\\b.dll",
            "..\\x.dll",
            "\\\\server\\x.dll",
            "C:x.dll",
            "a\0b",
            "x.dll:stream",
        ] {
            assert!(!is_relative_name(bad), "{bad:?}");
        }
    }
}

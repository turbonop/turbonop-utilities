//! Mach-O files: executables, dylibs, bundles, and objects, 32- and
//! 64-bit, either byte order, and universal ("fat") files holding several.
//!
//! [`MachO`] is a borrowed view of one image: its header, its load
//! commands ([`MachO::load_commands`]), segments and their sections, the
//! symbol table, and the link-edit tables the load commands locate
//! (dyld rebase/bind/export info, chained fixups, function starts, code
//! signature, ...). [`fat_archs`] lists a universal file's images.
//! Everything is bounds-checked: damage gives errors or fewer entries,
//! never a panic.
//!
//! # Provenance
//!
//! [`library_short_name`] follows LLVM's
//! `MachOObjectFile::guessLibraryShortName`
//! (`llvm/lib/Object/MachOObjectFile.cpp`) step for step, as of LLVM 24
//! (llvm-project `c74b358f44c3`) (Apache License 2.0 with LLVM
//! Exceptions: see LICENSE-LLVM).

#![no_std]

#[cfg(test)]
use turbonop_global_alloc as _;

extern crate alloc;

use alloc::string::String;
use alloc::vec::Vec;

use turbonop_core::{Endian, Error, ErrorKind, Result};

pub mod coredump;
mod cpu;
pub mod debugmap;
mod definitions;
pub mod fixups;
pub mod info;
pub mod objc;
pub mod raw;
pub mod relocation;
pub mod unwind_info;

pub use cpu::{CpuSubtype, CpuType};
pub use definitions::{
    FileKind, FileType, LoadCommandType, Platform, SectionType, StabType, SymbolType, Tool,
    file_kind, header_flags, indirect_symbol, magic, nlist, section_flags, segment_flags,
    vm_protection,
};
pub use fixups::{Export, Fixup, FixupKind, PtrAuth, PtrAuthKey};
pub use relocation::relocation_name;

use magic::{FAT_MAGIC, FAT_MAGIC_64, MH_CIGAM, MH_CIGAM_64, MH_MAGIC, MH_MAGIC_64};

fn read(data: &[u8], at: u64, n: usize, endian: Endian) -> Option<u64> {
    let start = usize::try_from(at).ok()?;
    let b = data.get(start..start.checked_add(n)?)?;
    let mut v = 0u64;
    match endian {
        Endian::Little => {
            for &x in b.iter().rev() {
                v = (v << 8) | u64::from(x);
            }
        }
        Endian::Big => {
            for &x in b {
                v = (v << 8) | u64::from(x);
            }
        }
    }
    Some(v)
}

fn u32_at(data: &[u8], at: u64, endian: Endian) -> Option<u32> {
    read(data, at, 4, endian).and_then(|v| u32::try_from(v).ok())
}

/// A fixed-size name field (`segname`, `sectname`), without its padding.
fn name16(b: &[u8]) -> &[u8] {
    let n = b.iter().position(|&c| c == 0).unwrap_or(b.len());
    &b[..n]
}

/// One image of a universal file.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FatArch {
    pub cputype: CpuType,
    pub cpusubtype: CpuSubtype,
    pub offset: u64,
    pub size: u64,
    pub align: u32,
}

/// Whether `data` is a universal file.
pub fn is_fat(data: &[u8]) -> bool {
    matches!(u32_at(data, 0, Endian::Big), Some(FAT_MAGIC | FAT_MAGIC_64))
        // Java class files share the magic; they have a version, not an
        // architecture count, in the next word (45 and up; universal files
        // hold a few architectures).
        && u32_at(data, 4, Endian::Big).is_some_and(|n| n <= 20)
}

/// The images of a universal file (`None` if it isn't one). The headers
/// are big-endian whatever the images are.
pub fn fat_archs(data: &[u8]) -> Option<Vec<FatArch>> {
    if !is_fat(data) {
        return None;
    }
    let wide = u32_at(data, 0, Endian::Big)? == FAT_MAGIC_64;
    let n = u32_at(data, 4, Endian::Big)?;
    let entry: u64 = if wide { 32 } else { 20 };
    let mut out = Vec::new();
    for i in 0..u64::from(n) {
        let at = 8 + i * entry;
        let be = |o: u64, w: usize| read(data, at + o, w, Endian::Big);
        let be32 = |o: u64| be(o, 4).and_then(|v| u32::try_from(v).ok());
        let one = || -> Option<FatArch> {
            Some(if wide {
                FatArch {
                    cputype: CpuType(be32(0)?),
                    cpusubtype: CpuSubtype(be32(4)?),
                    offset: be(8, 8)?,
                    size: be(16, 8)?,
                    align: be32(24)?,
                }
            } else {
                FatArch {
                    cputype: CpuType(be32(0)?),
                    cpusubtype: CpuSubtype(be32(4)?),
                    offset: be(8, 4)?,
                    size: be(12, 4)?,
                    align: be32(16)?,
                }
            })
        };
        // A truncated table gives the archs before the damage.
        let Some(a) = one() else { break };
        out.push(a);
    }
    Some(out)
}

/// The architectures [`CpuType::arch_name`] names, for choosing one by
/// name.
const NAMED: &[(CpuType, CpuSubtype)] = &[
    (CpuType::X86_64, CpuSubtype::X86_64_ALL),
    (CpuType::X86_64, CpuSubtype::X86_64_H),
    (CpuType::ARM64, CpuSubtype::ARM64_ALL),
    (CpuType::ARM64, CpuSubtype::ARM64E),
    (CpuType::ARM64_32, CpuSubtype::ARM64_32_V8),
    (CpuType::X86, CpuSubtype::I386_ALL),
    (CpuType::ARM, CpuSubtype::ARM_V6),
    (CpuType::ARM, CpuSubtype::ARM_V7),
    (CpuType::ARM, CpuSubtype::ARM_V7F),
    (CpuType::ARM, CpuSubtype::ARM_V7S),
    (CpuType::ARM, CpuSubtype::ARM_V7K),
    (CpuType::ARM, CpuSubtype::ARM_V8),
    (CpuType::POWERPC, CpuSubtype::POWERPC_ALL),
    (CpuType::POWERPC64, CpuSubtype::POWERPC_ALL),
];

/// The architecture to use from universal files (see [`set_preferred_arch`]):
/// a CPU type and subtype, or 0 for the host's.
static PREFERRED_CPU: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(0);
static PREFERRED_SUB: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(0);

/// Chooses the image of universal files that [`preferred_slice`] gives,
/// by its name (`arm64`, `x86_64`, as [`CpuType::arch_name`] names them; `None`:
/// the host's architecture, else the first). False if no architecture
/// has that name.
pub fn set_preferred_arch(name: Option<&str>) -> bool {
    use core::sync::atomic::Ordering::Relaxed;
    let Some(name) = name else {
        PREFERRED_CPU.store(0, Relaxed);
        return true;
    };
    match NAMED.iter().find(|&&(c, s)| c.arch_name(s) == name) {
        Some(&(c, s)) => {
            PREFERRED_CPU.store(c.0, Relaxed);
            PREFERRED_SUB.store(s.0, Relaxed);
            true
        }
        None => false,
    }
}

/// The choice [`set_preferred_arch`] made, as a number (0: the host's),
/// for keeping what is built from one image apart from another's.
pub fn preferred_arch_key() -> u64 {
    use core::sync::atomic::Ordering::Relaxed;
    u64::from(PREFERRED_CPU.load(Relaxed)) << 32 | u64::from(PREFERRED_SUB.load(Relaxed))
}

/// The names [`set_preferred_arch`] knows.
pub fn arch_names() -> impl Iterator<Item = alloc::string::String> {
    NAMED.iter().map(|&(c, s)| c.arch_name(s))
}

/// The image of the universal file `data` to use: the architecture
/// [`set_preferred_arch`] chose; else the host's (an `arm64` image on an
/// ARM64 host, `x86_64` on x64), else the first. `None` if `data` isn't a
/// universal file or holds no image whose bytes are all there.
pub fn preferred_slice(data: &[u8]) -> Option<(FatArch, &[u8])> {
    use core::sync::atomic::Ordering::Relaxed;
    let archs = fat_archs(data)?;
    let bytes = |a: &FatArch| {
        let start = usize::try_from(a.offset).ok()?;
        let end = start.checked_add(usize::try_from(a.size).ok()?)?;
        data.get(start..end)
    };
    let present: Vec<(FatArch, &[u8])> = archs
        .into_iter()
        .filter_map(|a| Some((a, bytes(&a)?)))
        .collect();
    let named = |c: CpuType, s: CpuSubtype| {
        let want = c.arch_name(s);
        present
            .iter()
            .find(|(a, _)| a.cputype.arch_name(a.cpusubtype) == want)
            .copied()
    };
    let cpu = PREFERRED_CPU.load(Relaxed);
    if cpu != 0 {
        return named(CpuType(cpu), CpuSubtype(PREFERRED_SUB.load(Relaxed)));
    }
    let host = if cfg!(target_arch = "aarch64") {
        Some((CpuType::ARM64, CpuSubtype::ARM64_ALL))
    } else if cfg!(target_arch = "x86_64") {
        Some((CpuType::X86_64, CpuSubtype::X86_64_ALL))
    } else {
        None
    };
    host.and_then(|(c, s)| named(c, s))
        .or_else(|| present.first().copied())
}

/// The size of a universal file's headers.
pub fn fat_header_size(data: &[u8]) -> u64 {
    let wide = u32_at(data, 0, Endian::Big) == Some(FAT_MAGIC_64);
    8 + u64::from(u32_at(data, 4, Endian::Big).unwrap_or(0)) * if wide { 32 } else { 20 }
}

/// The Mach header, normalized.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Header {
    pub is64: bool,
    pub endian: Endian,
    pub cputype: CpuType,
    pub cpusubtype: CpuSubtype,
    pub filetype: FileType,
    pub ncmds: u32,
    pub sizeofcmds: u32,
    pub flags: u32,
    /// The header's own size (28 or 32 bytes).
    pub size: u64,
}

/// A load command: its type and where its bytes lie.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LoadCommand<'d> {
    pub index: usize,
    pub cmd: LoadCommandType,
    pub offset: u64,
    pub size: u32,
    pub data: &'d [u8],
}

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

/// A section, normalized.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Section<'d> {
    /// Its index among all sections (sections are numbered from 1 in
    /// symbols' `n_sect`; this is that number less one).
    pub index: usize,
    pub sectname: &'d [u8],
    pub segname: &'d [u8],
    pub addr: u64,
    pub size: u64,
    pub offset: u32,
    pub align: u32,
    pub reloff: u32,
    pub nreloc: u32,
    pub flags: u32,
    pub reserved1: u32,
    pub reserved2: u32,
    pub reserved3: u32,
}

impl Section<'_> {
    /// Its type (`S_REGULAR`, `S_ZEROFILL`, ...: the low byte of its
    /// flags).
    pub fn kind(&self) -> SectionType {
        SectionType::from_flags(self.flags)
    }

    /// Whether the section occupies memory only (zero-fill).
    pub fn is_zerofill(&self) -> bool {
        self.kind().is_zerofill()
    }

    /// The bytes it occupies in the file.
    pub fn file_size(&self) -> u64 {
        if self.is_zerofill() { 0 } else { self.size }
    }
}

/// A segment (`LC_SEGMENT`/`LC_SEGMENT_64`) and its sections.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Segment<'d> {
    /// Its load command's index.
    pub command: usize,
    pub name: &'d [u8],
    pub vmaddr: u64,
    pub vmsize: u64,
    pub fileoff: u64,
    pub filesize: u64,
    pub maxprot: u32,
    pub initprot: u32,
    pub flags: u32,
    pub sections: Vec<Section<'d>>,
}

/// `LC_SYMTAB`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Symtab {
    pub symoff: u32,
    pub nsyms: u32,
    pub stroff: u32,
    pub strsize: u32,
}

/// `LC_DYSYMTAB`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Dysymtab {
    pub ilocalsym: u32,
    pub nlocalsym: u32,
    pub iextdefsym: u32,
    pub nextdefsym: u32,
    pub iundefsym: u32,
    pub nundefsym: u32,
    pub tocoff: u32,
    pub ntoc: u32,
    pub modtaboff: u32,
    pub nmodtab: u32,
    pub extrefsymoff: u32,
    pub nextrefsyms: u32,
    pub indirectsymoff: u32,
    pub nindirectsyms: u32,
    pub extreloff: u32,
    pub nextrel: u32,
    pub locreloff: u32,
    pub nlocrel: u32,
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

/// A symbol table entry, normalized.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Nlist<'d> {
    pub index: usize,
    pub name: &'d [u8],
    pub strx: u32,
    pub n_type: u8,
    pub n_sect: u8,
    pub n_desc: u16,
    pub n_value: u64,
}

impl Nlist<'_> {
    /// A debugger (STABS) entry.
    pub fn is_stab(&self) -> bool {
        self.n_type & nlist::N_STAB != 0
    }

    /// Its type (`N_TYPE`'s bits; a debugger entry's mean nothing).
    pub fn symbol_type(&self) -> SymbolType {
        SymbolType::from_n_type(self.n_type)
    }

    /// A debugger entry's type, or `None` for a symbol.
    pub fn stab_type(&self) -> Option<StabType> {
        self.is_stab().then_some(StabType(self.n_type))
    }

    /// Defined in a section.
    pub fn is_section_defined(&self) -> bool {
        !self.is_stab() && self.symbol_type() == SymbolType::SECT
    }
}

/// A section's relocation entry: a plain one (`relocation_info`), or a
/// scattered one (`scattered_relocation_info`, 32-bit targets' only).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Relocation {
    /// The offset in its section of what it relocates (`r_address`).
    pub address: u32,
    /// A plain entry's symbol (its index in the symbol table) if
    /// `external`, else its section's number (from 1; `R_ABS`, 0, for
    /// none): `r_symbolnum`. A scattered entry's is 0.
    pub symbolnum: u32,
    /// A scattered entry's value (`r_value`): the address it refers to.
    pub value: Option<u32>,
    /// Whether it is relative to the PC (`r_pcrel`).
    pub pcrel: bool,
    /// Its length, as a power of two: 0 a byte, 1 two, 2 four, 3 eight
    /// (`r_length`).
    pub length: u8,
    /// Whether `symbolnum` is a symbol's (`r_extern`).
    pub external: bool,
    /// Its type (`r_type`): `GENERIC_RELOC_*`, `X86_64_RELOC_*`,
    /// `ARM64_RELOC_*`, `ARM_RELOC_*`, `PPC_RELOC_*`.
    pub kind: u8,
}

impl Relocation {
    /// Whether it is a scattered entry.
    pub fn is_scattered(&self) -> bool {
        self.value.is_some()
    }
}

/// A relocation field (masked: it fits).
fn bits(v: u32) -> u8 {
    u8::try_from(v).unwrap_or(u8::MAX)
}

/// An `LC_BUILD_VERSION` command.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BuildVersion {
    /// `PLATFORM_MACOS`, `PLATFORM_IOS`, ...
    pub platform: Platform,
    /// The minimum OS version, as `xxxx.yy.zz` in nibbles (see
    /// [`version_string`]).
    pub minos: u32,
    /// The SDK's version (0: none).
    pub sdk: u32,
    /// The tools that built it.
    pub tools: Vec<BuildTool>,
}

/// A tool that built an image (`build_tool_version`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BuildTool {
    /// `TOOL_CLANG`, `TOOL_SWIFT`, `TOOL_LD`, `TOOL_LLD`, ...
    pub tool: Tool,
    /// Its version, encoded as [`BuildVersion::minos`] is.
    pub version: u32,
}

impl BuildVersion {
    /// The platform's name, as `ld -platform_version` spells it
    /// (`unknown(<n>)` for one it doesn't name; see [`Platform::name`]).
    pub fn platform_name(&self) -> String {
        use alloc::string::ToString;
        self.platform.to_string()
    }
}

impl BuildTool {
    /// The tool's name: `clang`, `swift`, `ld`, `lld`, ...
    pub fn name(&self) -> Option<&'static str> {
        self.tool.name()
    }
}

/// A version as Mach-O encodes it (`xxxx.yy.zz`, a nibble pair each for
/// the minor and patch): `13.0`, `1053.12`, `19.1.7`.
pub fn version_string(v: u32) -> String {
    let (major, minor, patch) = (v >> 16, (v >> 8) & 0xFF, v & 0xFF);
    if patch == 0 {
        alloc::format!("{major}.{minor}")
    } else {
        alloc::format!("{major}.{minor}.{patch}")
    }
}

/// One Mach-O image.
#[derive(Clone, Copy, Debug)]
pub struct MachO<'d> {
    data: &'d [u8],
    header: Header,
}

/// The universal file's header for `slices` (each: CPU type, subtype,
/// size, and alignment as a power of 2), in their order, and where each
/// slice goes, as LLVM 24's `writeUniversalBinaryToStream` writes it
/// (`FAT_MAGIC`, 32-bit fields; the gaps are zeros).
pub fn fat_layout(slices: &[(CpuType, CpuSubtype, u64, u32)]) -> Option<(Vec<u8>, Vec<u64>)> {
    let mut head = Vec::new();
    head.extend_from_slice(&FAT_MAGIC.to_be_bytes());
    head.extend_from_slice(&u32::try_from(slices.len()).ok()?.to_be_bytes());
    let mut at = 8 + 20 * slices.len() as u64;
    let mut offsets = Vec::with_capacity(slices.len());
    for &(cputype, cpusubtype, size, align) in slices {
        let a = 1u64 << align;
        at = at.div_ceil(a) * a;
        offsets.push(at);
        head.extend_from_slice(&cputype.0.to_be_bytes());
        head.extend_from_slice(&cpusubtype.0.to_be_bytes());
        head.extend_from_slice(&u32::try_from(at).ok()?.to_be_bytes());
        head.extend_from_slice(&u32::try_from(size).ok()?.to_be_bytes());
        head.extend_from_slice(&align.to_be_bytes());
        at += size;
    }
    Some((head, offsets))
}

/// Whether `data` starts with a (thin) Mach-O magic, of either byte order.
pub fn is_macho(data: &[u8]) -> bool {
    matches!(
        u32_at(data, 0, Endian::Little),
        Some(MH_MAGIC | MH_MAGIC_64 | MH_CIGAM | MH_CIGAM_64)
    )
}

impl<'d> MachO<'d> {
    pub fn parse(data: &'d [u8]) -> Result<Self> {
        let magic = u32_at(data, 0, Endian::Little).ok_or(Error::new(
            ErrorKind::Truncated,
            0,
            "Mach-O magic",
        ))?;
        let (is64, endian) = match magic {
            MH_MAGIC => (false, Endian::Little),
            MH_MAGIC_64 => (true, Endian::Little),
            MH_CIGAM => (false, Endian::Big),
            MH_CIGAM_64 => (true, Endian::Big),
            _ => return Err(Error::new(ErrorKind::BadMagic, 0, "Mach-O magic")),
        };
        let truncated = Error::new(ErrorKind::Truncated, 0, "Mach-O header");
        let f = |o: u64| u32_at(data, o, endian).ok_or(truncated);
        let size = if is64 { 32 } else { 28 };
        if (data.len() as u64) < size {
            return Err(truncated);
        }
        let header = Header {
            is64,
            endian,
            cputype: CpuType(f(4)?),
            cpusubtype: CpuSubtype(f(8)?),
            filetype: FileType(f(12)?),
            ncmds: f(16)?,
            sizeofcmds: f(20)?,
            flags: f(24)?,
            size,
        };
        Ok(Self { data, header })
    }

    pub fn data(&self) -> &'d [u8] {
        self.data
    }

    pub fn header(&self) -> &Header {
        &self.header
    }

    pub fn endian(&self) -> Endian {
        self.header.endian
    }

    pub fn is_object(&self) -> bool {
        self.header.filetype == FileType::OBJECT
    }

    fn u32(&self, at: u64) -> Option<u32> {
        u32_at(self.data, at, self.header.endian)
    }

    fn word(&self, at: u64) -> Option<u64> {
        read(
            self.data,
            at,
            if self.header.is64 { 8 } else { 4 },
            self.header.endian,
        )
    }

    /// The load commands, in order. Iteration stops at a command whose
    /// size is too small or runs past the command area or file.
    /// The string a load command's `lc_str` field (at `field`) names: from
    /// its offset in the command to the first NUL, or the command's end.
    fn lc_str(&self, lc: &LoadCommand<'d>, field: usize) -> Option<&'d [u8]> {
        let b: [u8; 4] = lc.data.get(field..field + 4)?.try_into().ok()?;
        let off = match self.header.endian {
            Endian::Big => u32::from_be_bytes(b),
            Endian::Little => u32::from_le_bytes(b),
        };
        let rest = lc.data.get(usize::try_from(off).ok()?..)?;
        let end = turbonop_core::find_nul(rest).unwrap_or(rest.len());
        Some(&rest[..end])
    }

    /// The libraries the image links: `LC_LOAD_DYLIB`, `LC_LOAD_WEAK_DYLIB`,
    /// `LC_REEXPORT_DYLIB`, `LC_LAZY_LOAD_DYLIB`, and `LC_LOAD_UPWARD_DYLIB`,
    /// in order (a bind's library ordinal is its index here, from 1).
    pub fn dylibs(&self) -> Vec<Dylib<'d>> {
        self.load_commands()
            .iter()
            .filter(|lc| {
                matches!(
                    lc.cmd,
                    LoadCommandType::LOAD_DYLIB
                        | LoadCommandType::LOAD_WEAK_DYLIB
                        | LoadCommandType::REEXPORT_DYLIB
                        | LoadCommandType::LAZY_LOAD_DYLIB
                        | LoadCommandType::LOAD_UPWARD_DYLIB
                )
            })
            .map(|lc| Dylib {
                cmd: lc.cmd,
                name: self.lc_str(lc, 8).unwrap_or_default(),
                current_version: self.u32(lc.offset + 16).unwrap_or(0),
                compatibility_version: self.u32(lc.offset + 20).unwrap_or(0),
                size: lc.size,
            })
            .collect()
    }

    /// The image's own install name (`LC_ID_DYLIB`), for a library.
    pub fn install_name(&self) -> Option<&'d [u8]> {
        let lc = self
            .load_commands()
            .into_iter()
            .find(|lc| lc.cmd == LoadCommandType::ID_DYLIB)?;
        self.lc_str(&lc, 8)
    }

    /// The run paths (`LC_RPATH`), in order.
    pub fn rpaths(&self) -> Vec<&'d [u8]> {
        self.load_commands()
            .iter()
            .filter(|lc| lc.cmd == LoadCommandType::RPATH)
            .filter_map(|lc| self.lc_str(lc, 8))
            .collect()
    }

    pub fn load_commands(&self) -> Vec<LoadCommand<'d>> {
        let mut out = Vec::new();
        let mut at = self.header.size;
        let end =
            (self.header.size + u64::from(self.header.sizeofcmds)).min(self.data.len() as u64);
        for index in 0..self.header.ncmds as usize {
            let (Some(cmd), Some(size)) = (self.u32(at), self.u32(at + 4)) else {
                break;
            };
            if size < 8 || at + u64::from(size) > end {
                break;
            }
            let Ok(start) = usize::try_from(at) else {
                break;
            };
            out.push(LoadCommand {
                index,
                cmd: LoadCommandType(cmd),
                offset: at,
                size,
                data: &self.data[start..start + size as usize],
            });
            at += u64::from(size);
        }
        out
    }

    /// The segments and their sections, in load-command order.
    pub fn segments(&self) -> Vec<Segment<'d>> {
        let mut out = Vec::new();
        let mut section_index = 0;
        for lc in self.load_commands() {
            let wide = match lc.cmd {
                LoadCommandType::SEGMENT_64 => true,
                LoadCommandType::SEGMENT => false,
                _ => continue,
            };
            let Some(s) = self.segment(&lc, wide, &mut section_index) else {
                continue;
            };
            out.push(s);
        }
        out
    }

    fn segment(
        &self,
        lc: &LoadCommand<'d>,
        wide: bool,
        section_index: &mut usize,
    ) -> Option<Segment<'d>> {
        let at = lc.offset;
        let w: u64 = if wide { 8 } else { 4 };
        let wn = if wide { 8 } else { 4 };
        let word = |o: u64| read(self.data, at + o, wn, self.header.endian);
        let name = name16(lc.data.get(8..24)?);
        let vmaddr = word(24)?;
        let vmsize = word(24 + w)?;
        let fileoff = word(24 + 2 * w)?;
        let filesize = word(24 + 3 * w)?;
        let p = 24 + 4 * w;
        let (maxprot, initprot, nsects, flags) = (
            self.u32(at + p)?,
            self.u32(at + p + 4)?,
            self.u32(at + p + 8)?,
            self.u32(at + p + 12)?,
        );
        let first = p + 16;
        let entry = if wide { 80 } else { 68 };
        let fits = (u64::from(lc.size).saturating_sub(first)) / entry;
        let mut sections = Vec::new();
        for i in 0..u64::from(nsects).min(fits) {
            let s = at + first + i * entry;
            let b = self
                .data
                .get(usize::try_from(s).ok()?..usize::try_from(s + entry).ok()?)?;
            let sw = |o: u64| read(self.data, s + o, wn, self.header.endian);
            let rest = 32 + 2 * w;
            let f = |k: u64| self.u32(s + rest + 4 * k);
            sections.push(Section {
                index: *section_index,
                sectname: name16(&b[0..16]),
                segname: name16(&b[16..32]),
                addr: sw(32)?,
                size: sw(32 + w)?,
                offset: f(0)?,
                align: f(1)?,
                reloff: f(2)?,
                nreloc: f(3)?,
                flags: f(4)?,
                reserved1: f(5)?,
                reserved2: f(6)?,
                reserved3: if wide { f(7)? } else { 0 },
            });
            *section_index += 1;
        }
        Some(Segment {
            command: lc.index,
            name,
            vmaddr,
            vmsize,
            fileoff,
            filesize,
            maxprot,
            initprot,
            flags,
            sections,
        })
    }

    /// Every section, numbered as symbols' `n_sect` counts (less one).
    pub fn sections(&self) -> Vec<Section<'d>> {
        self.segments()
            .into_iter()
            .flat_map(|s| s.sections)
            .collect()
    }

    fn command(&self, cmd: LoadCommandType) -> Option<LoadCommand<'d>> {
        self.load_commands().into_iter().find(|c| c.cmd == cmd)
    }

    fn fields<const N: usize>(&self, lc: &LoadCommand<'_>) -> Option<[u32; N]> {
        let mut out = [0u32; N];
        for (i, v) in out.iter_mut().enumerate() {
            if 8 + 4 * (i as u64 + 1) > u64::from(lc.size) {
                return None;
            }
            *v = self.u32(lc.offset + 8 + 4 * i as u64)?;
        }
        Some(out)
    }

    pub fn symtab(&self) -> Option<Symtab> {
        let [symoff, nsyms, stroff, strsize] =
            self.fields(&self.command(LoadCommandType::SYMTAB)?)?;
        Some(Symtab {
            symoff,
            nsyms,
            stroff,
            strsize,
        })
    }

    pub fn dysymtab(&self) -> Option<Dysymtab> {
        let f: [u32; 18] = self.fields(&self.command(LoadCommandType::DYSYMTAB)?)?;
        Some(Dysymtab {
            ilocalsym: f[0],
            nlocalsym: f[1],
            iextdefsym: f[2],
            nextdefsym: f[3],
            iundefsym: f[4],
            nundefsym: f[5],
            tocoff: f[6],
            ntoc: f[7],
            modtaboff: f[8],
            nmodtab: f[9],
            extrefsymoff: f[10],
            nextrefsyms: f[11],
            indirectsymoff: f[12],
            nindirectsyms: f[13],
            extreloff: f[14],
            nextrel: f[15],
            locreloff: f[16],
            nlocrel: f[17],
        })
    }

    /// The dyld info tables of a load command (`LC_DYLD_INFO`/`_ONLY`).
    pub fn dyld_info(&self, lc: &LoadCommand<'_>) -> Option<DyldInfo> {
        let f: [u32; 10] = self.fields(lc)?;
        Some(DyldInfo {
            rebase: (f[0], f[1]),
            bind: (f[2], f[3]),
            weak_bind: (f[4], f[5]),
            lazy_bind: (f[6], f[7]),
            export: (f[8], f[9]),
        })
    }

    /// A `linkedit_data_command`'s (offset, size).
    pub fn linkedit_data(&self, lc: &LoadCommand<'_>) -> Option<(u32, u32)> {
        let [off, size] = self.fields(lc)?;
        Some((off, size))
    }

    /// `LC_BUILD_VERSION`: the platform, the OS versions, and the tools
    /// that built the image (each command's; an image normally has one).
    pub fn build_versions(&self) -> Vec<BuildVersion> {
        let mut out = Vec::new();
        for lc in self.load_commands() {
            if lc.cmd != LoadCommandType::BUILD_VERSION {
                continue;
            }
            let at = lc.offset;
            let (Some(platform), Some(minos), Some(sdk), Some(ntools)) = (
                self.u32(at + 8),
                self.u32(at + 12),
                self.u32(at + 16),
                self.u32(at + 20),
            ) else {
                continue;
            };
            // (The tools are within the command.)
            let room = u64::from(lc.size).saturating_sub(24) / 8;
            let tools = (0..u64::from(ntools).min(room))
                .map_while(|i| {
                    let t = at + 24 + 8 * i;
                    Some(BuildTool {
                        tool: Tool(self.u32(t)?),
                        version: self.u32(t + 4)?,
                    })
                })
                .collect();
            out.push(BuildVersion {
                platform: Platform(platform),
                minos,
                sdk,
                tools,
            });
        }
        out
    }

    /// The linker that built the image, as `LC_BUILD_VERSION` names it
    /// (`TOOL_LD`, Apple's ld64 or its successor, or `TOOL_LLD`), if it
    /// names one.
    pub fn linker(&self) -> Option<BuildTool> {
        self.build_versions()
            .into_iter()
            .flat_map(|b| b.tools)
            .find(|t| matches!(t.tool, Tool::LD | Tool::LLD))
    }

    /// The relocation entries of `section` (an object's, normally), as
    /// LLVM reads them: an entry whose address has its high bit set is
    /// scattered, except on x86-64 and ARM64, which have none; a plain
    /// entry's fields are packed from the low bits of its second word on
    /// a little-endian target, from the high bits on a big-endian one. At
    /// most the entries the file has.
    pub fn relocations(&self, section: &Section<'_>) -> Vec<Relocation> {
        let mut out = Vec::new();
        let cpu = self.header.cputype;
        let scatters = cpu != CpuType::X86_64 && cpu != CpuType::ARM64;
        let big = self.header.endian == Endian::Big;
        for i in 0..u64::from(section.nreloc) {
            let at = u64::from(section.reloff) + i * 8;
            let (Some(a), Some(b)) = (self.u32(at), self.u32(at + 4)) else {
                break;
            };
            if scatters && a & relocation::R_SCATTERED != 0 {
                out.push(Relocation {
                    address: a & 0x00FF_FFFF,
                    symbolnum: 0,
                    value: Some(b),
                    pcrel: (a >> 30) & 1 != 0,
                    length: bits(a >> 28 & 3),
                    external: false,
                    kind: bits(a >> 24 & 0xF),
                });
                continue;
            }
            let (symbolnum, pcrel, length, external, kind) = if big {
                (b >> 8, (b >> 7) & 1, (b >> 5) & 3, (b >> 4) & 1, b & 0xF)
            } else {
                (
                    b & 0x00FF_FFFF,
                    (b >> 24) & 1,
                    (b >> 25) & 3,
                    (b >> 27) & 1,
                    b >> 28,
                )
            };
            out.push(Relocation {
                address: a,
                symbolnum,
                value: None,
                pcrel: pcrel != 0,
                length: bits(length),
                external: external != 0,
                kind: bits(kind),
            });
        }
        out
    }

    /// `LC_UUID`.
    pub fn uuid(&self) -> Option<[u8; 16]> {
        let lc = self.command(LoadCommandType::UUID)?;
        lc.data.get(8..24)?.try_into().ok()
    }

    /// The size of one symbol table entry.
    pub fn nlist_size(&self) -> u64 {
        if self.header.is64 { 16 } else { 12 }
    }

    /// The symbol table's entries, names resolved through the string
    /// table (names past it are empty).
    pub fn symbols(&self) -> Vec<Nlist<'d>> {
        let mut out = Vec::new();
        let Some(st) = self.symtab() else {
            return out;
        };
        let n = self.nlist_size();
        let strtab = {
            let s = (st.stroff as usize).min(self.data.len());
            let e = s.saturating_add(st.strsize as usize).min(self.data.len());
            &self.data[s..e]
        };
        for i in 0..u64::from(st.nsyms) {
            let at = u64::from(st.symoff) + i * n;
            let (Some(strx), Some(b), Some(desc), Some(value)) = (
                self.u32(at),
                usize::try_from(at)
                    .ok()
                    .and_then(|a| self.data.get(a + 4..a + 6)),
                read(self.data, at + 6, 2, self.header.endian),
                self.word(at + 8),
            ) else {
                break;
            };
            let name = strtab.get(strx as usize..).map_or(&[][..], |r| {
                &r[..r.iter().position(|&c| c == 0).unwrap_or(r.len())]
            });
            out.push(Nlist {
                index: out.len(),
                name,
                strx,
                n_type: b[0],
                n_sect: b[1],
                n_desc: u16::try_from(desc).unwrap_or(0),
                n_value: value,
            });
        }
        out
    }
}

#[cfg(test)]
mod tests;
#[cfg(test)]
mod unwind_info_tests;

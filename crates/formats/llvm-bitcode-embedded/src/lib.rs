//! Bitcode where it's kept: a bitcode file itself (bare or wrapped),
//! objects' sections (ELF's `.llvmbc` and fat LTO objects' `.llvm.lto`,
//! Mach-O's `__LLVM,__bitcode`, COFF's `.llvmbc`, WebAssembly's `.llvmbc`
//! custom section), each with the command line beside it (`.llvmcmd`,
//! `__LLVM,__cmdline`), universal Mach-O files' slices, and archives'
//! members (LTO objects, or objects with bitcode in them).
//!
//! A linked image's section can hold several modules' bitcode back to
//! back: each is found ([`turbonop_llvm_bitcode::split`]).
//!
//! Above the formats: objects' (and ELF and Mach-O images') sections are
//! read through the object view (`turbonop-object-any`), archives'
//! members with `turbonop-archive`, WebAssembly modules with
//! `turbonop-wasm`, and universal files with `turbonop-macho`; the
//! bitcode is `turbonop-llvm-bitcode`'s.
//!
//! # Evidence
//!
//! Covers finding bitcode in each place above. Leaves out: reading it (the
//! bitstream is `turbonop-llvm-bitcode`'s, the IR `turbonop-llvm-module`'s), and
//! PE images' sections (the object view reads COFF objects alone).
//!
//! No oracle test: `tests/embedded.rs` (CI) finds the bitcode that
//! tools/llvm-bitcode/build.cmd put in testdata/llvm-bitcode's fixtures (embedded in
//! ELF, Mach-O, COFF, and WebAssembly objects, wrapped, in an archive's
//! members, two modules in one file, back to back in a section, in a
//! universal file's slice) and checks each module defines what its source
//! does (`objects_embed_bitcode`, `wrapped_bitcode`, `archive_members`,
//! `two_modules_in_one_file`, `back_to_back_in_a_section`,
//! `universal_slices`), and nothing where there is none
//! (`nothing_found_elsewhere`). Damage: the `bitcode` fuzz target (every
//! file's embedded modules, and their IR), its fixed findings replayed by
//! apps/fuzz's `regressions` test (CI).

#![no_std]
#![warn(missing_docs)]

extern crate alloc;

use alloc::borrow::Cow;
use alloc::vec::Vec;

use turbonop_archive::Archive;
use turbonop_coff::{FileKind, Machine};
use turbonop_core::u16_le_at;
use turbonop_llvm_bitcode::{is_bitcode, split};
use turbonop_object::{ObjectSection, ObjectView};
use turbonop_object_any::AnyObject;

/// What held the bitcode.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Container {
    /// The file (or member) is bitcode.
    File,
    /// An ELF object or image's section.
    Elf,
    /// A Mach-O file's section.
    MachO,
    /// A COFF object's section.
    Coff,
    /// A WebAssembly module's custom section.
    Wasm,
}

/// A universal Mach-O file's slice: its CPU type and subtype.
pub type Slice = (turbonop_macho::CpuType, turbonop_macho::CpuSubtype);

/// Bitcode found in a file.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Embedded<'d> {
    /// What held it.
    pub container: Container,
    /// The archive member it's in (its name), if any.
    pub member: Option<Cow<'d, [u8]>>,
    /// The universal Mach-O slice it's in, if any.
    pub slice: Option<Slice>,
    /// The section it's in, if any.
    pub section: Option<Cow<'d, [u8]>>,
    /// Where it starts in the file.
    pub offset: u64,
    /// The bitcode (from its magic, or its wrapper).
    pub data: &'d [u8],
    /// The compiler's command line, from the section beside it (NUL
    /// separated), if any.
    pub command_line: Option<&'d [u8]>,
}

/// Sections that hold bitcode (ELF, COFF, WebAssembly).
const BITCODE_SECTIONS: &[&[u8]] = &[b".llvmbc", b".llvm.lto"];
/// The section that holds the command line.
const COMMAND_SECTION: &[u8] = b".llvmcmd";

/// COFF machines: objects of others aren't taken for COFF.
const COFF_MACHINES: &[Machine] = &[
    Machine::I386,
    Machine::AMD64,
    Machine::ARM64,
    Machine::ARMNT,
    Machine::ARM64EC,
    Machine::ARM64X,
    Machine::ARM,
    Machine::IA64,
    Machine::RISCV32,
    Machine::RISCV64,
    Machine::RISCV128,
];

/// Where in the file a part is: its offset, and the member and slice it's
/// in.
#[derive(Clone)]
struct Place<'d> {
    base: u64,
    member: Option<Cow<'d, [u8]>>,
    slice: Option<Slice>,
}

struct Finder<'d> {
    out: Vec<Embedded<'d>>,
}

impl<'d> Finder<'d> {
    fn section(
        &mut self,
        container: Container,
        place: &Place<'d>,
        name: Cow<'d, [u8]>,
        offset: u64,
        data: &'d [u8],
        command_line: Option<&'d [u8]>,
    ) {
        for (at, bc) in split(data) {
            self.out.push(Embedded {
                container,
                member: place.member.clone(),
                slice: place.slice,
                section: Some(name.clone()),
                offset: offset + at as u64,
                data: bc,
                command_line,
            });
        }
    }

    fn file(&mut self, data: &'d [u8], place: Place<'d>, depth: u32) {
        if is_bitcode(data) {
            self.out.push(Embedded {
                container: Container::File,
                member: place.member,
                slice: place.slice,
                section: None,
                offset: place.base,
                data,
                command_line: None,
            });
            return;
        }
        if turbonop_elf::Elf::is_elf(data) {
            if let Ok(o) = AnyObject::parse_any(data) {
                self.sections(&o, Container::Elf, data, &place);
            }
            return;
        }
        if turbonop_macho::is_fat(data) {
            if depth > 0 {
                return;
            }
            for a in turbonop_macho::fat_archs(data).unwrap_or_default() {
                let (Ok(start), Ok(size)) = (usize::try_from(a.offset), usize::try_from(a.size))
                else {
                    continue;
                };
                let Some(bytes) = data.get(start..start.saturating_add(size)) else {
                    continue;
                };
                let slice = Place {
                    base: place.base + a.offset,
                    member: place.member.clone(),
                    slice: Some((a.cputype, a.cpusubtype)),
                };
                self.file(bytes, slice, depth + 1);
            }
            return;
        }
        if turbonop_macho::is_macho(data)
            && let Ok(o) = AnyObject::parse_any(data)
        {
            self.sections(&o, Container::MachO, data, &place);
            return;
        }
        if turbonop_wasm::is_wasm(data) {
            self.wasm(data, &place);
            return;
        }
        if data.starts_with(turbonop_archive::MAGIC) {
            if depth > 0 {
                return;
            }
            let Ok(archive) = Archive::parse(data) else {
                return;
            };
            for m in archive.files() {
                let member = Place {
                    base: place.base + m.data_offset,
                    member: Some(m.name),
                    slice: place.slice,
                };
                self.file(m.data, member, depth + 1);
            }
            return;
        }
        let coff = match turbonop_coff::file_kind(data) {
            Some(FileKind::BigObj) => true,
            Some(FileKind::Object) => {
                u16_le_at(data, 0).is_some_and(|m| COFF_MACHINES.contains(&Machine(m)))
                    && u16_le_at(data, 16) == Some(0)
            }
            Some(FileKind::Image | FileKind::Import | FileKind::Ltcg | FileKind::Anonymous)
            | None => false,
        };
        if coff && let Ok(o) = turbonop_coff_object::ObjectFile::parse(data) {
            self.sections(&AnyObject::Coff(o), Container::Coff, data, &place);
        }
    }

    /// The bitcode sections of an object (or image) read as one, `data`
    /// its bytes.
    fn sections(
        &mut self,
        object: &AnyObject<'d>,
        container: Container,
        data: &'d [u8],
        place: &Place<'d>,
    ) {
        let macho = container == Container::MachO;
        let is_command = |s: &ObjectSection<'_>| {
            if macho {
                s.segment == b"__LLVM" && s.name == b"__cmdline"
            } else {
                s.name == COMMAND_SECTION
            }
        };
        let holds_bitcode = |s: &ObjectSection<'_>| {
            if macho {
                s.segment == b"__LLVM" && s.name == b"__bitcode"
            } else {
                BITCODE_SECTIONS.contains(&s.name)
            }
        };
        let command_line = object.sections().find(is_command).and_then(|s| s.contents);
        for s in object.sections().filter(holds_bitcode) {
            let Some(bytes) = s.contents else { continue };
            let Some(at) = offset_in(data, bytes) else {
                continue;
            };
            let name = if macho {
                Cow::Borrowed(&b"__LLVM,__bitcode"[..])
            } else {
                Cow::Borrowed(s.name)
            };
            self.section(container, place, name, place.base + at, bytes, command_line);
        }
    }

    /// A WebAssembly module's bitcode custom sections.
    fn wasm(&mut self, data: &'d [u8], place: &Place<'d>) {
        let Ok(m) = turbonop_wasm::Module::parse(data) else {
            return;
        };
        let body = |s: &turbonop_wasm::Section<'_>| {
            let start = usize::try_from(s.data_offset).ok()?;
            let end = usize::try_from(s.contents_offset + s.contents_size).ok()?;
            data.get(start..end)
        };
        let command_line = m
            .sections()
            .iter()
            .find(|s| s.id == turbonop_wasm::SECTION_CUSTOM && s.name == COMMAND_SECTION)
            .and_then(body);
        for s in m
            .sections()
            .iter()
            .filter(|s| s.id == turbonop_wasm::SECTION_CUSTOM && BITCODE_SECTIONS.contains(&s.name))
        {
            let Some(bytes) = body(s) else { continue };
            self.section(
                Container::Wasm,
                place,
                Cow::Borrowed(s.name),
                place.base + s.data_offset,
                bytes,
                command_line,
            );
        }
    }
}

/// Where `part` (a slice of `data`) starts in `data`.
fn offset_in(data: &[u8], part: &[u8]) -> Option<u64> {
    let at = (part.as_ptr() as usize).checked_sub(data.as_ptr() as usize)?;
    (data.get(at..at.checked_add(part.len())?)?.as_ptr() == part.as_ptr()).then_some(at as u64)
}

/// The bitcode in `data`: the file itself, its sections, its slices'
/// sections, or its members' (one level of archive or universal file).
pub fn find(data: &[u8]) -> Vec<Embedded<'_>> {
    let mut f = Finder { out: Vec::new() };
    let place = Place {
        base: 0,
        member: None,
        slice: None,
    };
    f.file(data, place, 0);
    f.out
}

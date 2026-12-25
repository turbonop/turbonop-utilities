//! A format-independent view of executables and object files.
//!
//! [`ImageView`] is what every kind of file here offers alike: the
//! architecture, the sections and their file and memory extents, the load
//! layout, the code's and the debug information's identities, symbols,
//! imports, exports, and libraries, initializers, and unwind tables. Each
//! kind has its view ([`PeImage`], [`CoffObject`], [`ElfImage`],
//! [`ElfObject`], [`MachOImage`], [`MachOObject`], [`WasmModule`]): its
//! format's reader, and what the view makes of it, once (its sections in
//! the common form, its segments, its unwind tables). [`AnyImage`] is any of
//! them, read from a file whose format it detects, and dispatches the view
//! to its kind's; generic code is run on its kind's directly with
//! [`AnyImage::visit`]. Format-specific details stay available through the
//! readers (see [`AnyImage::pe`], [`AnyImage::coff_object`],
//! [`AnyImage::elf_image`], [`AnyImage::elf_object`], [`AnyImage::macho_image`],
//! [`AnyImage::macho_object`], [`AnyImage::wasm`]; what PE images and COFF
//! objects share, [`AnyImage::coff`], and likewise [`AnyImage::elf`] and
//! [`AnyImage::macho`]).
//!
//! (The trait and the enum are one crate, unlike `turbonop-isa` and
//! `turbonop-isa-any`: the kinds' views hold what the view makes of each
//! format's reader, which the readers' own users, dumps, linkers, and
//! archivers, don't make; so they are here, beside the enum, not in the
//! format crates.)
//!
//! # Addresses
//!
//! Addresses are `u64`s in the file's own address space, in the form its
//! native tools use: RVAs (relative to the image base) for PE images,
//! virtual addresses for ELF and Mach-O, and offsets into the code
//! section's contents for WebAssembly (as DWARF has them), and offsets into
//! the file for Java's and Android's bytecode and LLVM's bitcode. COFF and ELF
//! objects have no address space: their sections are laid out as a linker
//! would (see [`Section::address`]). Mach-O objects lay their sections out in
//! one.
//!
//! A universal (fat) Mach-O file holds several images: [`AnyImage::parse`]
//! reads the host's architecture's (else the first), [`AnyImage::parse_with`]
//! the one a `turbonop_macho::SliceChoice` chooses; its offsets are within
//! that image.
//!
//! # Evidence
//!
//! Covers what every kind of file has alike, for PE images, COFF objects,
//! ELF images and objects, Mach-O images and objects, and WebAssembly
//! modules. Leaves out: what is one format's (its reader's) and an image's loader relocations as a typed view (`pointer_slots` gives
//! where they point).
//!
//! Its oracles, and how they're checked:
//!
//! - llvm-readobj (LLVM 24): `tests/it/readobj.rs` (CI) checks the view's
//!   sections and architecture of testdata's ELF, Mach-O, and WebAssembly
//!   files against `--sections` (`elf_sections_are_readobjs`,
//!   `macho_sections_are_readobjs`, `wasm_sections_are_readobjs`), and
//!   pointer slots against readobj's relocations (`mips_pointer_slots`,
//!   `elf_pointer_slots`, `android_packed_relocations`).
//! - PE images: no oracle file; `tests/it/image.rs` (CI) checks the view of
//!   SizeBench's test binaries in testdata against what their builds are
//!   (`x64_dll`, `debug_id_matches_pdb_reference`, `bytes_at`,
//!   `architectures`), and of COFF objects (`coff_object`).
//! - LLVM bitcode's sections and symbols: turbonop-llvm-module's tests, against
//!   llvm-bcanalyzer; and `bitcode_symbols_are_llvm_nms` (CI).
//! - Each kind's section flags: the unit tests (`src/pe.rs`, `src/elf.rs`,
//!   `src/macho.rs`, `src/wasm.rs`).
//! - Damage: `truncated_inputs_are_errors_not_panics`,
//!   `corrupted_images_do_not_panic`, and
//!   `truncated_and_corrupt_files_do_not_panic` (CI), and the `pe`,
//!   `coff`, `elf`, `macho`, and `wasm` fuzz targets (each reads the view:
//!   architecture, sections and their bytes, debug identities, symbols),
//!   their fixed findings replayed by apps/fuzz's `regressions` test (CI).

#![no_std]
#![warn(missing_docs)]

#[cfg(test)]
use turbonop_global_alloc as _;

extern crate alloc;
// (`OnceLock`: what the views make once, shared between threads.)
extern crate std;

mod arch;
mod bitcode;
mod bytecode;
mod common;
mod elf;
mod imports;
pub mod initializers;
mod macho;
mod pe;
mod placed;
mod section;
pub mod static_library;
mod symbols;
mod thumb;
mod view;
mod wasm;

use alloc::vec::Vec;

use turbonop_coff_object::ObjectFile;
use turbonop_core::{Endian, Error, ErrorKind, Result};
use turbonop_elf::Elf;
use turbonop_macho::{MachO, SliceChoice};
use turbonop_pe_image::ImageFile;
use turbonop_wasm::Module;

pub use arch::{Arch, Hybrid};
pub use bitcode::{BitcodeFile, UNIVERSAL_BITCODE, is_bitcode, is_universal_bitcode};
pub use bytecode::{BytecodeFile, BytecodeKind};
pub use elf::{ElfImage, ElfObject};
pub use imports::{ImportSlot, Imported};
pub use macho::{MachOImage, MachOObject};
/// A COFF section's characteristics, as [`SectionFlags`].
pub use pe::coff_section_flags;
pub use pe::{CoffObject, PeImage};
pub use section::{Section, SectionFlags};
pub use static_library::StaticLibrary;
pub use symbols::{ImageSymbol, SymbolKind, SymbolSource};
pub use thumb::ThumbCode;
pub use turbonop_object_placed::{PlacedSymbol, Placement, Reference, ReferenceKind};
pub use view::{
    CodeId, Export, ExportTarget, ImageView, InitializerList, Library, LibraryKind, Mapping,
    Segment, UnwindKind, UnwindTable, Visit, When,
};
pub use wasm::{
    WASM_MEMORY, WasmModule, function_addresses as wasm_function_addresses,
    function_range as wasm_function_range,
};

/// The container format of a file. (Exhaustive: a new format is a compile
/// error where formats are matched.)
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Format {
    /// A PE image (`.exe`, `.dll`, `.sys`, ...).
    Pe,
    /// A COFF object (`.obj`).
    Coff,
    /// An ELF file: executable, shared object, relocatable object, or core
    /// dump.
    Elf,
    /// A (thin) Mach-O file.
    MachO,
    /// A WebAssembly module.
    Wasm,
    /// A file of Java's or Android's bytecode, or an archive of them.
    Bytecode(BytecodeKind),
    /// A file of LLVM bitcode.
    Bitcode,
}

impl Format {
    /// Its name, as text shows it: `PE`, `COFF`, `ELF`, `Mach-O`,
    /// `WebAssembly`.
    pub fn name(self) -> &'static str {
        match self {
            Format::Pe => "PE",
            Format::Coff => "COFF",
            Format::Elf => "ELF",
            Format::MachO => "Mach-O",
            Format::Wasm => "WebAssembly",
            Format::Bytecode(kind) => kind.name(),
            Format::Bitcode => "LLVM bitcode",
        }
    }
}

/// What type of file a file is: linked, or an input to linking (what each
/// format's header says, made general: `turbonop_elf::FileType`,
/// `turbonop_macho::FileType`, PE's characteristics). (Exhaustive: callers
/// match every type.)
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum FileType {
    /// A linked executable or shared library, with an address space.
    Linked,
    /// A relocatable object.
    Object,
    /// A process's memory, dumped (an ELF or Mach-O core file).
    Dump,
    /// Debug information only, its image's sections described but empty
    /// (a dSYM's DWARF file).
    Debug,
}

/// What identifies the debug information that matches a file.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum DebugId<'data> {
    /// A PDB 7.0 file (CodeView `RSDS` record): its GUID and age, and the
    /// path the linker wrote it to.
    Pdb {
        /// The PDB's GUID.
        guid: [u8; 16],
        /// Its age (how many times it has been written).
        age: u32,
        /// The path the linker wrote it to.
        path: &'data [u8],
    },
    /// A PDB 2.0 file (CodeView `NB10` record): its signature (a time
    /// stamp) and age, and the path the linker wrote it to.
    Pdb20 {
        /// Its signature (a time stamp).
        signature: u32,
        /// Its age.
        age: u32,
        /// The path the linker wrote it to.
        path: &'data [u8],
    },
    /// A build ID (ELF's `NT_GNU_BUILD_ID` note, a WebAssembly `build_id`
    /// section), which the separate debug file has too; debuginfod and
    /// `.build-id/xx/yyyy.debug` directories find files by it.
    BuildId(&'data [u8]),
    /// A Mach-O image's `LC_UUID`, which its dSYM has too.
    Uuid([u8; 16]),
    /// The name of a separate debug file (ELF's `.gnu_debuglink`, with the
    /// file's CRC-32; WebAssembly's `external_debug_info`, without).
    DebugLink {
        /// The file's name (or path, for WebAssembly).
        path: &'data [u8],
        /// The CRC-32 of its contents.
        crc: Option<u32>,
    },
    /// A supplementary debug file shared by several (`dwz`'s
    /// `.gnu_debugaltlink`): its path and build ID.
    AltLink {
        /// The supplementary file's path.
        path: &'data [u8],
        /// Its build ID.
        build_id: &'data [u8],
    },
}

/// A word the loader writes an address into (a pointer the image holds):
/// where it is, how wide, and the address it holds, if the image says
/// (its address convention's: an RVA for PE). An address taken from
/// another module (an import's) isn't known.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct PointerSlot {
    /// Where the slot is.
    pub address: u64,
    /// Its width in bytes.
    pub width: u8,
    /// The address it holds, if known.
    pub target: Option<u64>,
}

/// An executable or object file, of any supported format: each kind's view
/// (see [`ImageView`], which it dispatches to its kind's). Exhaustive: a new
/// kind is a compile error where kinds are matched.
#[derive(Clone, Debug)]
pub enum AnyImage<'data> {
    /// A PE image.
    Pe(PeImage<'data>),
    /// A COFF object.
    CoffObject(CoffObject<'data>),
    /// An ELF image: an executable, a shared object, or a core file.
    Elf(ElfImage<'data>),
    /// A relocatable ELF object.
    ElfObject(ElfObject<'data>),
    /// A (thin) Mach-O image: an executable, a dylib, a bundle, a dSYM, a
    /// core file, ...
    MachO(MachOImage<'data>),
    /// A (thin) relocatable Mach-O object.
    MachOObject(MachOObject<'data>),
    /// A WebAssembly module.
    Wasm(WasmModule<'data>),
    /// A file of Java's or Android's bytecode.
    Bytecode(BytecodeFile<'data>),
    /// A file of LLVM bitcode.
    Bitcode(BitcodeFile<'data>),
    /// A static library of objects: they are all of one of the kinds above,
    /// which [`ImageView::format`] says.
    StaticLibrary(StaticLibrary<'data>),
}

/// `$body` with `$v` each kind's view.
macro_rules! dispatch {
    ($image:expr, $v:ident => $body:expr) => {
        match $image {
            AnyImage::Pe($v) => $body,
            AnyImage::CoffObject($v) => $body,
            AnyImage::Elf($v) => $body,
            AnyImage::ElfObject($v) => $body,
            AnyImage::MachO($v) => $body,
            AnyImage::MachOObject($v) => $body,
            AnyImage::Wasm($v) => $body,
            AnyImage::Bytecode($v) => $body,
            AnyImage::Bitcode($v) => $body,
            AnyImage::StaticLibrary($v) => $body,
        }
    };
}

impl<'data> AnyImage<'data> {
    /// Whether `section` is loaded, and has an address to be loaded at: in
    /// an object, those laid out (see [`Section::address`]).
    pub fn is_laid_out(&self, section: &Section<'_>) -> bool {
        // (Of a library, each object says.)
        let of = |image: &Self| match image {
            AnyImage::StaticLibrary(_) => section.address != 0,
            _ => common::is_laid_out(image.format(), section),
        };
        section.vm_size > 0
            && !section.flags.contains(SectionFlags::NOT_LOADED)
            && (self.kind() != FileType::Object || of(self))
    }

    /// Whether what `section` holds is never written: as its flags say; or,
    /// in a WebAssembly module, whose memory is all writable, as wasm-ld
    /// names it.
    pub fn is_constant(&self, section: &Section<'_>) -> bool {
        !section.flags.contains(SectionFlags::NOT_LOADED)
            && if self.wasm().is_some() {
                section.name.starts_with(b".rodata")
            } else {
                !section.flags.contains(SectionFlags::WRITE)
            }
    }

    /// Whether the image's data holds pointers that `slots` (its own:
    /// [`ImageView::pointer_slots`]) doesn't say: one linked at its address,
    /// whose linker resolved them in place. (Of an ELF program that is, the
    /// loader still fills in what other modules define.)
    pub fn holds_pointers_in_place(&self, slots: &[PointerSlot]) -> bool {
        // (An object's linker hasn't yet.)
        self.kind() != FileType::Object
            && (slots.is_empty()
                || self
                    .elf()
                    .is_some_and(|e| e.header().kind == turbonop_elf::FileType::Executable))
    }

    /// Says which code of a stripped 32-bit ARM ELF image is T32, once its
    /// functions were found, as how they're reached shows: what
    /// [`ThumbCode::of`] gives from then on. (The first to say it is taken
    /// at its word; of another image, nothing is kept.)
    pub fn settle_thumb(&self, thumb: ThumbCode) {
        if let AnyImage::Elf(elf) = self {
            let _ = elf.settled_thumb().set(thumb);
        }
    }

    /// Whether 32-bit ARM code that no symbol says the encoding of is taken
    /// to be Thumb's (T32), not A32: Windows's always is; an ELF image's is
    /// if its entry point is, or, with none (a library), if most of the
    /// functions it exports are; a Mach-O image's, if most of its functions
    /// are.
    pub fn is_thumb(&self) -> bool {
        if self.arch() != Arch::Arm {
            return false;
        }
        if let AnyImage::StaticLibrary(l) = self {
            return l.members().iter().any(|m| m.image.is_thumb());
        }
        let Some(elf) = self.elf() else {
            if let Some(m) = self.macho_image() {
                let starts = m.function_starts();
                return 2 * starts.iter().filter(|&&a| a & 1 != 0).count() > starts.len();
            }
            return self.coff().is_some();
        };
        match elf.header().entry {
            0 => {
                let mut thumb = [0usize; 2];
                let tables = elf.sections().iter();
                for table in tables.filter(|s| s.kind == turbonop_elf::SectionType::DYNSYM) {
                    for s in elf.symbols_in(table) {
                        if s.kind == turbonop_elf::SymbolType::FUNC && s.value != 0 {
                            thumb[usize::from(s.value & 1 != 0)] += 1;
                        }
                    }
                }
                thumb[1] > thumb[0]
            }
            entry => entry & 1 != 0,
        }
    }

    /// Parses `data`, detecting its format (a universal file's image: the
    /// host's architecture's, else the first).
    pub fn parse(data: &'data [u8]) -> Result<Self> {
        Self::parse_with(data, SliceChoice::Host)
    }

    /// Parses `data`, detecting its format; of a universal file, the image
    /// `slice` chooses.
    pub fn parse_with(data: &'data [u8], slice: SliceChoice) -> Result<Self> {
        if turbonop_archive::Archive::is_archive(data) {
            if is_bitcode(data) {
                return BitcodeFile::parse(data).map(AnyImage::Bitcode);
            }
            return StaticLibrary::parse(data).map(AnyImage::StaticLibrary);
        }
        if data.starts_with(b"MZ") {
            return ImageFile::parse(data).map(|f| AnyImage::Pe(PeImage::new(f)));
        }
        if Elf::is_elf(data) {
            let elf = Elf::parse(data)?;
            return Ok(if elf.is_object() {
                AnyImage::ElfObject(ElfObject::new(turbonop_elf_object::ObjectFile::new(elf)?))
            } else {
                // (Without section headers, those its segments show.)
                let file = turbonop_elf_image::ImageFile::new(elf)?.with_sections_inferred();
                AnyImage::Elf(ElfImage::new(file))
            });
        }
        if turbonop_macho::is_macho(data) {
            return Self::macho_file(MachO::parse(data)?);
        }
        // (Before a universal file, whose magic number a class file has.)
        if let Some(kind) = BytecodeKind::of(data) {
            return BytecodeFile::parse(data, kind).map(AnyImage::Bytecode);
        }
        if turbonop_macho::is_fat(data) {
            // One of its images: the one chosen.
            let Some((_, slice)) = turbonop_macho::fat_slice(data, slice) else {
                return Err(Error::new(
                    ErrorKind::Unsupported,
                    0,
                    "a universal file without the architecture asked for",
                ));
            };
            if is_bitcode(slice) {
                // (Its bitcode is told apart by the whole file's bytes, in
                // many places; and by them this isn't it.)
                return Err(Error::new(ErrorKind::Unsupported, 0, UNIVERSAL_BITCODE));
            }
            if turbonop_archive::Archive::is_archive(slice) {
                return StaticLibrary::parse(slice).map(AnyImage::StaticLibrary);
            }
            return Self::macho_file(MachO::parse(slice)?);
        }
        if turbonop_llvm_bitcode::is_bitcode(data) {
            return BitcodeFile::parse(data).map(AnyImage::Bitcode);
        }
        if turbonop_wasm::is_wasm(data) {
            return Module::parse(data).map(|m| AnyImage::Wasm(WasmModule::new(m)));
        }
        // (But a `/bigobj` one: its header's class ID.)
        if turbonop_coff::file_kind(data) == Some(turbonop_coff::FileKind::BigObj) {
            return ObjectFile::parse(data).map(|o| AnyImage::CoffObject(CoffObject::new(o)));
        }
        // A COFF object has no magic number, only a machine type. Accept
        // only machine types we know, so that arbitrary data is not taken
        // for an object.
        match data.get(..2) {
            Some(&[lo, hi]) if turbonop_coff::Machine(u16::from_le_bytes([lo, hi])).is_known() => {
                ObjectFile::parse(data).map(|o| AnyImage::CoffObject(CoffObject::new(o)))
            }
            Some(_) => Err(Error::new(ErrorKind::BadMagic, 0, not_an_image(data))),
            None => Err(Error::new(ErrorKind::Truncated, 0, "file format")),
        }
    }

    /// What the function pointers of a WebAssembly module call: each place
    /// of its first table that holds one of its own functions (a function
    /// pointer's value is a place) and that function's address, by place.
    /// Empty for every other format, whose function pointers are
    /// addresses.
    pub fn function_table(&self) -> Vec<(u64, u64)> {
        self.wasm().map(wasm::function_table).unwrap_or_default()
    }

    /// A thin Mach-O file: an object or an image, by its file type.
    fn macho_file(m: MachO<'data>) -> Result<Self> {
        Ok(if m.is_object() {
            AnyImage::MachOObject(MachOObject::new(turbonop_macho_object::ObjectFile::new(m)?))
        } else {
            AnyImage::MachO(MachOImage::new(turbonop_macho_image::ImageFile::new(m)?))
        })
    }

    /// Runs `v` on the view of the kind this is: generic code, compiled once
    /// for each kind, dispatched once.
    pub fn visit<V: Visit<'data>>(&self, v: V) -> V::Output {
        dispatch!(self, image => v.visit(image))
    }

    /// The underlying PE reader, if this is a PE image.
    pub fn pe(&self) -> Option<&ImageFile<'data>> {
        match self {
            AnyImage::Pe(pe) => Some(pe.file()),
            _ => None,
        }
    }

    /// The underlying COFF object reader, if this is a COFF object.
    pub fn coff_object(&self) -> Option<&ObjectFile<'data>> {
        match self {
            AnyImage::CoffObject(o) => Some(o.file()),
            _ => None,
        }
    }

    /// What it has of COFF (its headers, sections, and symbols), if it is
    /// a PE image or a COFF object.
    pub fn coff(&self) -> Option<&turbonop_coff::Coff<'data>> {
        match self {
            AnyImage::Pe(pe) => Some(pe.file().coff()),
            AnyImage::CoffObject(o) => Some(o.file().coff()),
            _ => None,
        }
    }

    /// The underlying ELF image reader, if this is an ELF image.
    pub fn elf_image(&self) -> Option<&turbonop_elf_image::ImageFile<'data>> {
        match self {
            AnyImage::Elf(image) => Some(image.file()),
            _ => None,
        }
    }

    /// The underlying ELF object reader, if this is a relocatable ELF
    /// object.
    pub fn elf_object(&self) -> Option<&turbonop_elf_object::ObjectFile<'data>> {
        match self {
            AnyImage::ElfObject(o) => Some(o.file()),
            _ => None,
        }
    }

    /// What it has of ELF (its header, sections, symbols, and notes), if it
    /// is an ELF image or object.
    pub fn elf(&self) -> Option<&Elf<'data>> {
        match self {
            AnyImage::Elf(image) => Some(image.file().elf()),
            AnyImage::ElfObject(o) => Some(o.file().elf()),
            _ => None,
        }
    }

    /// What a Mach-O image or object shares (its header, load commands,
    /// sections, symbols), if this is either.
    pub fn macho(&self) -> Option<&MachO<'data>> {
        match self {
            AnyImage::MachO(image) => Some(image.file().macho()),
            AnyImage::MachOObject(o) => Some(o.file().macho()),
            _ => None,
        }
    }

    /// The Mach-O image reader, if this is a Mach-O image.
    pub fn macho_image(&self) -> Option<&turbonop_macho_image::ImageFile<'data>> {
        match self {
            AnyImage::MachO(image) => Some(image.file()),
            _ => None,
        }
    }

    /// The Mach-O object reader, if this is a relocatable Mach-O object.
    pub fn macho_object(&self) -> Option<&turbonop_macho_object::ObjectFile<'data>> {
        match self {
            AnyImage::MachOObject(o) => Some(o.file()),
            _ => None,
        }
    }

    /// The file of Java's or Android's bytecode, if this is one.
    pub fn bytecode(&self) -> Option<&BytecodeFile<'data>> {
        match self {
            AnyImage::Bytecode(b) => Some(b),
            _ => None,
        }
    }

    /// The file of LLVM bitcode, if this is one.
    pub fn bitcode(&self) -> Option<&BitcodeFile<'data>> {
        match self {
            AnyImage::Bitcode(b) => Some(b),
            _ => None,
        }
    }

    /// This, or of a static library its first object: for what is alike in
    /// all of them, as the flags of its header mostly are.
    pub fn representative(&self) -> &Self {
        self.static_library()
            .and_then(|l| l.members().first())
            .map_or(self, |m| &m.image)
    }

    /// The static library, if this is one.
    pub fn static_library(&self) -> Option<&StaticLibrary<'data>> {
        match self {
            AnyImage::StaticLibrary(l) => Some(l),
            _ => None,
        }
    }

    /// The underlying WebAssembly reader, if this is a module.
    pub fn wasm(&self) -> Option<&Module<'data>> {
        match self {
            AnyImage::Wasm(m) => Some(m.file()),
            _ => None,
        }
    }
}

impl<'data> ImageView<'data> for AnyImage<'data> {
    fn data(&self) -> &'data [u8] {
        dispatch!(self, v => v.data())
    }

    fn format(&self) -> Format {
        dispatch!(self, v => v.format())
    }

    fn kind(&self) -> FileType {
        dispatch!(self, v => v.kind())
    }

    fn arch(&self) -> Arch {
        dispatch!(self, v => v.arch())
    }

    fn hybrid(&self) -> Option<Hybrid> {
        dispatch!(self, v => v.hybrid())
    }

    fn endian(&self) -> Endian {
        dispatch!(self, v => v.endian())
    }

    fn symbol_prefix(&self) -> &'static str {
        dispatch!(self, v => v.symbol_prefix())
    }

    fn sections(&self) -> &[Section<'data>] {
        dispatch!(self, v => v.sections())
    }

    fn section_by_name(&self, name: &[u8]) -> Option<&Section<'data>> {
        dispatch!(self, v => v.section_by_name(name))
    }

    fn section_data(&self, section: &Section<'_>) -> Option<&'data [u8]> {
        dispatch!(self, v => v.section_data(section))
    }

    fn section_alignment(&self) -> Option<u64> {
        dispatch!(self, v => v.section_alignment())
    }

    fn file_alignment(&self) -> Option<u64> {
        dispatch!(self, v => v.file_alignment())
    }

    fn image_base(&self) -> u64 {
        dispatch!(self, v => v.image_base())
    }

    fn shown_address(&self, address: u64) -> u64 {
        dispatch!(self, v => v.shown_address(address))
    }

    fn pointer_base(&self) -> u64 {
        dispatch!(self, v => v.pointer_base())
    }

    fn bytes_at(&self, address: u64, len: u64) -> Option<&'data [u8]> {
        dispatch!(self, v => v.bytes_at(address, len))
    }

    fn address_to_offset(&self, address: u64) -> Option<u64> {
        dispatch!(self, v => v.address_to_offset(address))
    }

    fn entry(&self) -> Option<u64> {
        dispatch!(self, v => v.entry())
    }

    fn segments(&self) -> &[Segment<'data>] {
        dispatch!(self, v => v.segments())
    }

    fn mapping(&self) -> Option<Mapping> {
        dispatch!(self, v => v.mapping())
    }

    fn extent(&self) -> Option<(u64, u64)> {
        dispatch!(self, v => v.extent())
    }

    fn code_id(&self) -> Option<CodeId<'data>> {
        dispatch!(self, v => v.code_id())
    }

    fn debug_ids(&self) -> Vec<DebugId<'data>> {
        dispatch!(self, v => v.debug_ids())
    }

    fn symbols(&self) -> Vec<ImageSymbol<'data>> {
        dispatch!(self, v => v.symbols())
    }

    fn libraries(&self) -> Vec<Library<'data>> {
        dispatch!(self, v => v.libraries())
    }

    fn exports(&self) -> Vec<Export<'data>> {
        dispatch!(self, v => v.exports())
    }

    fn import_slots(&self) -> Vec<ImportSlot<'data>> {
        dispatch!(self, v => v.import_slots())
    }

    fn pointer_slots(&self) -> Vec<PointerSlot> {
        dispatch!(self, v => v.pointer_slots())
    }

    fn initializers(&self) -> Vec<InitializerList> {
        dispatch!(self, v => v.initializers())
    }

    fn tls_callbacks(&self) -> Vec<u64> {
        dispatch!(self, v => v.tls_callbacks())
    }

    fn unwind_tables(&self) -> &[UnwindTable<'data>] {
        dispatch!(self, v => v.unwind_tables())
    }

    fn unwind_table(&self, kind: UnwindKind) -> Option<&UnwindTable<'data>> {
        dispatch!(self, v => v.unwind_table(kind))
    }
}

/// What [`AnyImage::parse`]'s error says was being read, of a file that is no
/// image or object: a static library with no object that is read.
pub const STATIC_LIBRARY: &str = "a static library of no objects that are read";
/// Of a file that is a PDB.
pub const PDB: &str = "a PDB";
/// Of a file that is none of those either.
pub const UNKNOWN_FORMAT: &str = "file format";

/// Which of those `data` is.
fn not_an_image(data: &[u8]) -> &'static str {
    if data.starts_with(b"<bigaf>\n") {
        STATIC_LIBRARY
    } else if data.starts_with(b"Microsoft C/C++ ") {
        PDB
    } else {
        UNKNOWN_FORMAT
    }
}

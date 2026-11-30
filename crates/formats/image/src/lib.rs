//! A format-independent view of executables and object files.
//!
//! [`Image`] wraps a format-specific reader (PE/COFF, ELF, Mach-O, or
//! WebAssembly) and presents what analyses that are not format-specific
//! need: the architecture, the sections and their file and memory extents,
//! and the identity of the debug information that goes with the file.
//! Format-specific details stay available through the wrapped reader (see
//! [`Image::pe`], [`Image::coff_object`], [`Image::elf_image`],
//! [`Image::elf_object`], [`Image::macho_image`], [`Image::macho_object`],
//! [`Image::wasm`]; what PE images and COFF objects share, [`Image::coff`],
//! and likewise [`Image::elf`] and [`Image::macho`]).
//!
//! # Addresses
//!
//! Addresses are `u64`s in the file's own address space, in the form its
//! native tools use: RVAs (relative to the image base) for PE images,
//! virtual addresses for ELF and Mach-O, and offsets into the code
//! section's contents for WebAssembly (as DWARF has them). COFF and ELF
//! objects have no address space: their sections all have address 0.
//! Mach-O objects lay their sections out in one.
//!
//! A universal (fat) Mach-O file holds several images: [`Image::parse`]
//! reads the host's architecture's (else the first), [`Image::parse_with`]
//! the one a `turbonop_macho::SliceChoice` chooses; its offsets are within
//! that image.

#![no_std]
#![warn(missing_docs)]

#[cfg(test)]
use turbonop_global_alloc as _;

extern crate alloc;

mod arch;
mod elf;
mod imports;
mod macho;
mod pe;
mod section;
mod symbols;
mod wasm;

use alloc::vec::Vec;

use turbonop_coff_object::ObjectFile;
use turbonop_core::{Error, ErrorKind, Result};
use turbonop_elf::Elf;
use turbonop_macho::{MachO, SliceChoice};
use turbonop_pe_image::ImageFile;
use turbonop_wasm::Module;

pub use arch::{Arch, Hybrid};
pub use imports::{ImportSlot, Imported};
pub use pe::CoffObject;
/// A COFF section's characteristics, as [`SectionFlags`].
pub use pe::flags as coff_section_flags;
pub use section::{Section, SectionFlags};
pub use symbols::{ImageSymbol, SymbolKind, SymbolSource};
pub use wasm::MEMORY as WASM_MEMORY;

/// The container format of a file.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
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
}

/// Whether a file is linked, or an input to linking.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Kind {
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
    pub addr: u64,
    /// Its width in bytes.
    pub width: u8,
    /// The address it holds, if known.
    pub target: Option<u64>,
}

/// An executable or object file, of any supported format.
#[derive(Clone, Debug)]
#[non_exhaustive]
pub enum Image<'data> {
    /// A PE image.
    Pe(ImageFile<'data>),
    /// A COFF object.
    CoffObject(CoffObject<'data>),
    /// An ELF image: an executable, a shared object, or a core file.
    Elf(turbonop_elf_image::ImageFile<'data>),
    /// A relocatable ELF object.
    ElfObject(elf::ElfObject<'data>),
    /// A (thin) Mach-O image: an executable, a dylib, a bundle, a dSYM, a
    /// core file, ...
    MachO(turbonop_macho_image::ImageFile<'data>),
    /// A (thin) relocatable Mach-O object.
    MachOObject(turbonop_macho_object::ObjectFile<'data>),
    /// A WebAssembly module.
    Wasm(Module<'data>),
}

impl<'data> Image<'data> {
    /// Parses `data`, detecting its format (a universal file's image: the
    /// host's architecture's, else the first).
    pub fn parse(data: &'data [u8]) -> Result<Self> {
        Self::parse_with(data, SliceChoice::Host)
    }

    /// Parses `data`, detecting its format; of a universal file, the image
    /// `slice` chooses.
    pub fn parse_with(data: &'data [u8], slice: SliceChoice) -> Result<Self> {
        if data.starts_with(b"MZ") {
            return ImageFile::parse(data).map(Image::Pe);
        }
        if Elf::is_elf(data) {
            let elf = Elf::parse(data)?;
            return Ok(if elf.is_object() {
                Image::ElfObject(elf::ElfObject::new(turbonop_elf_object::ObjectFile::new(
                    elf,
                )?))
            } else {
                Image::Elf(turbonop_elf_image::ImageFile::new(elf)?)
            });
        }
        if turbonop_macho::is_macho(data) {
            return Self::macho_file(MachO::parse(data)?);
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
            return Self::macho_file(MachO::parse(slice)?);
        }
        if turbonop_wasm::is_wasm(data) {
            return Module::parse(data).map(Image::Wasm);
        }
        // A COFF object has no magic number, only a machine type. Accept
        // only machine types we know, so that arbitrary data is not taken
        // for an object.
        match data.get(..2) {
            Some(&[lo, hi]) if turbonop_coff::Machine(u16::from_le_bytes([lo, hi])).is_known() => {
                ObjectFile::parse(data).map(|o| Image::CoffObject(CoffObject::new(o)))
            }
            Some(_) => Err(Error::new(ErrorKind::BadMagic, 0, "file format")),
            None => Err(Error::new(ErrorKind::Truncated, 0, "file format")),
        }
    }

    /// The underlying PE reader, if this is a PE image.
    pub fn pe(&self) -> Option<&ImageFile<'data>> {
        match self {
            Image::Pe(pe) => Some(pe),
            _ => None,
        }
    }

    /// The underlying COFF object reader, if this is a COFF object.
    pub fn coff_object(&self) -> Option<&ObjectFile<'data>> {
        match self {
            Image::CoffObject(o) => Some(o.file()),
            _ => None,
        }
    }

    /// What it has of COFF (its headers, sections, and symbols), if it is
    /// a PE image or a COFF object.
    pub fn coff(&self) -> Option<&turbonop_coff::Coff<'data>> {
        match self {
            Image::Pe(pe) => Some(pe.coff()),
            Image::CoffObject(o) => Some(o.file().coff()),
            _ => None,
        }
    }

    /// The underlying ELF image reader, if this is an ELF image.
    pub fn elf_image(&self) -> Option<&turbonop_elf_image::ImageFile<'data>> {
        match self {
            Image::Elf(image) => Some(image),
            _ => None,
        }
    }

    /// The underlying ELF object reader, if this is a relocatable ELF
    /// object.
    pub fn elf_object(&self) -> Option<&turbonop_elf_object::ObjectFile<'data>> {
        match self {
            Image::ElfObject(o) => Some(o.file()),
            _ => None,
        }
    }

    /// What it has of ELF (its header, sections, symbols, and notes), if it
    /// is an ELF image or object.
    pub fn elf(&self) -> Option<&Elf<'data>> {
        match self {
            Image::Elf(image) => Some(image.elf()),
            Image::ElfObject(o) => Some(o.file().elf()),
            _ => None,
        }
    }

    /// A thin Mach-O file: an object or an image, by its file type.
    fn macho_file(m: MachO<'data>) -> Result<Self> {
        Ok(if m.is_object() {
            Image::MachOObject(turbonop_macho_object::ObjectFile::new(m)?)
        } else {
            Image::MachO(turbonop_macho_image::ImageFile::new(m)?)
        })
    }

    /// What a Mach-O image or object shares (its header, load commands,
    /// sections, symbols), if this is either.
    pub fn macho(&self) -> Option<&MachO<'data>> {
        match self {
            Image::MachO(image) => Some(image.macho()),
            Image::MachOObject(o) => Some(o.macho()),
            _ => None,
        }
    }

    /// The Mach-O image reader, if this is a Mach-O image.
    pub fn macho_image(&self) -> Option<&turbonop_macho_image::ImageFile<'data>> {
        match self {
            Image::MachO(image) => Some(image),
            _ => None,
        }
    }

    /// The Mach-O object reader, if this is a relocatable Mach-O object.
    pub fn macho_object(&self) -> Option<&turbonop_macho_object::ObjectFile<'data>> {
        match self {
            Image::MachOObject(o) => Some(o),
            _ => None,
        }
    }

    /// The underlying WebAssembly reader, if this is a module.
    pub fn wasm(&self) -> Option<&Module<'data>> {
        match self {
            Image::Wasm(m) => Some(m),
            _ => None,
        }
    }

    /// The file's bytes.
    pub fn data(&self) -> &'data [u8] {
        match self {
            Image::Pe(pe) => pe.data(),
            Image::CoffObject(o) => o.file().data(),
            Image::Elf(image) => image.data(),
            Image::ElfObject(o) => o.file().data(),
            Image::MachO(image) => image.data(),
            Image::MachOObject(o) => o.data(),
            Image::Wasm(m) => m.data(),
        }
    }

    /// Its container format.
    pub fn format(&self) -> Format {
        match self {
            Image::Pe(_) => Format::Pe,
            Image::CoffObject(_) => Format::Coff,
            Image::Elf(_) | Image::ElfObject(_) => Format::Elf,
            Image::MachO(_) | Image::MachOObject(_) => Format::MachO,
            Image::Wasm(_) => Format::Wasm,
        }
    }

    /// Whether it is linked, an object, a dump, or debug information only.
    pub fn kind(&self) -> Kind {
        match self {
            Image::Pe(pe) if pe::debug_only(pe) => Kind::Debug,
            Image::Pe(_) => Kind::Linked,
            Image::CoffObject(_) => Kind::Object,
            Image::Elf(image) => elf::kind(image.elf()),
            Image::ElfObject(_) => Kind::Object,
            Image::MachO(image) => macho::kind(image.macho()),
            Image::MachOObject(_) => Kind::Object,
            Image::Wasm(m) => wasm::kind(m),
        }
    }

    /// The byte order of its data.
    pub fn endian(&self) -> turbonop_core::Endian {
        match self {
            Image::Elf(image) => image.endian(),
            Image::ElfObject(o) => o.file().endian(),
            Image::MachO(image) => image.endian(),
            Image::MachOObject(o) => o.endian(),
            Image::Pe(_) | Image::CoffObject(_) | Image::Wasm(_) => turbonop_core::Endian::Little,
        }
    }

    /// The instruction set of its code (for a hybrid image, of its native
    /// code: see [`Image::hybrid`]).
    pub fn arch(&self) -> Arch {
        match self {
            Image::Pe(pe) => pe.machine().arch(),
            Image::CoffObject(o) => o.file().machine().arch(),
            Image::Elf(image) => image.machine().arch(image.class()),
            Image::ElfObject(o) => o.file().machine().arch(o.file().class()),
            Image::MachO(image) => image.header().cputype.arch(),
            Image::MachOObject(o) => o.header().cputype.arch(),
            Image::Wasm(m) if m.is_memory64() => Arch::Wasm64,
            Image::Wasm(_) => Arch::Wasm32,
        }
    }

    /// How the image mixes code of several architectures, if it does.
    pub fn hybrid(&self) -> Option<Hybrid> {
        match self {
            Image::Pe(pe) => Hybrid::from_coff_machine(pe.machine()),
            Image::CoffObject(o) => Hybrid::from_coff_machine(o.file().machine()),
            _ => None,
        }
    }

    /// What addresses in this API are relative to: for PE images, the
    /// address the image prefers to be loaded at (its addresses are RVAs);
    /// 0 for everything else (their addresses are already virtual), and for
    /// objects. Add it to an address for the address the format's own
    /// tools show.
    pub fn image_base(&self) -> u64 {
        match self {
            Image::Pe(pe) => pe.optional_header().image_base().get(),
            _ => 0,
        }
    }

    /// An address of the image (see the crate's addresses) as the
    /// format's own tools show it: a PE image's at its preferred base (a
    /// virtual address); a WebAssembly module's data at its address in
    /// linear memory (its code's offsets as they are); others' as they
    /// are.
    pub fn shown_address(&self, addr: u64) -> u64 {
        match self {
            Image::Wasm(_) if addr >= wasm::MEMORY => addr - wasm::MEMORY,
            _ => addr.wrapping_add(self.image_base()),
        }
    }

    /// What a pointer's value, as the program holds it, is less the
    /// address in the image it points to (wrapping): a PE image's
    /// preferred base; a WebAssembly module's pointers, addresses in its
    /// linear memory, are less [`WASM_MEMORY`] (its functions' are table
    /// indices, which point at no address); 0 elsewhere.
    pub fn pointer_base(&self) -> u64 {
        match self {
            Image::Wasm(_) => wasm::MEMORY.wrapping_neg(),
            _ => self.image_base(),
        }
    }

    /// The sections, in file order.
    pub fn sections(&self) -> Vec<Section<'data>> {
        match self {
            Image::Pe(pe) => pe::image_sections(pe),
            Image::CoffObject(o) => pe::object_sections(o),
            Image::Elf(image) => elf::sections(image.elf(), None),
            Image::ElfObject(o) => elf::sections(o.file().elf(), Some(o.section_addresses())),
            Image::MachO(image) => macho::sections(image.macho()),
            Image::MachOObject(o) => macho::sections(o.macho()),
            Image::Wasm(m) => wasm::sections(m),
        }
    }

    /// The alignment of sections in memory, for linked images.
    pub fn section_alignment(&self) -> Option<u64> {
        match self {
            Image::Pe(pe) => Some(u64::from(pe.optional_header().section_alignment())),
            _ => None,
        }
    }

    /// The alignment of section data in the file, for linked images.
    pub fn file_alignment(&self) -> Option<u64> {
        match self {
            Image::Pe(pe) => Some(u64::from(pe.optional_header().file_alignment())),
            _ => None,
        }
    }

    /// The identities of the debug information files for this image, in the
    /// order the image lists them.
    pub fn debug_ids(&self) -> Vec<DebugId<'data>> {
        match self {
            Image::Pe(pe) => pe::debug_ids(pe),
            // (A `.gnu_debuglink` section, should an object have one.)
            Image::CoffObject(o) => pe::gnu_debuglink(o.file().coff()).into_iter().collect(),
            Image::Elf(image) => elf::debug_ids(image.elf(), image.build_id()),
            Image::ElfObject(o) => elf::debug_ids(o.file().elf(), o.file().elf().build_id()),
            Image::MachO(image) => macho::debug_ids(image.macho()),
            Image::MachOObject(o) => macho::debug_ids(o.macho()),
            Image::Wasm(m) => wasm::debug_ids(m),
        }
    }

    /// The words the loader writes addresses into, by address: PE's base
    /// relocations and import address tables; ELF's dynamic relocations
    /// that write an address (relative, absolute, GOT and PLT entries,
    /// indirect functions) and its packed relative relocations (RELR);
    /// Mach-O's rebases and binds (chained fixups, or the older opcodes).
    /// Objects have none: their relocations are the linker's. (Those that
    /// hold another module's address, [`Image::import_slots`] names.)
    pub fn pointer_slots(&self) -> Vec<PointerSlot> {
        let mut out = match self {
            Image::Pe(pe) => pe::pointer_slots(pe),
            Image::Elf(image) => elf::pointer_slots(image),
            Image::MachO(image) => macho::pointer_slots(image),
            Image::CoffObject(_) | Image::ElfObject(_) | Image::MachOObject(_) | Image::Wasm(_) => {
                Vec::new()
            }
        };
        // (A PE image's imports are bound without relocations: its import
        // address tables.)
        if self.pe().is_some() {
            out.extend(self.import_slots().into_iter().map(|s| PointerSlot {
                addr: s.addr,
                width: s.width,
                target: None,
            }));
        }
        out.sort_unstable_by_key(|s| s.addr);
        out.dedup_by_key(|s| s.addr);
        out
    }

    /// Where it starts running, if it says (see the crate's addresses): a
    /// PE image's `AddressOfEntryPoint` (a DLL's `DllMain` caller), an ELF
    /// file's `e_entry`, a Mach-O executable's `LC_MAIN`, a WebAssembly
    /// module's start function (or else its `_start` export, a WASI
    /// command's). `None` for objects, and images that have none.
    pub fn entry(&self) -> Option<u64> {
        if self.kind() != Kind::Linked {
            return None;
        }
        let at = match self {
            Image::Pe(pe) => u64::from(pe.optional_header().address_of_entry_point()),
            Image::CoffObject(_) | Image::ElfObject(_) | Image::MachOObject(_) => return None,
            Image::Elf(image) => image.header().entry,
            Image::MachO(image) => image.entry()?,
            Image::Wasm(m) => {
                let index = m.start_function().or_else(|| {
                    m.exports()
                        .into_iter()
                        .find(|e| e.kind == 0 && e.name == b"_start")
                        .map(|e| e.index)
                })?;
                return wasm::function_address(m, index);
            }
        };
        // (0 is no entry point: a resource-only DLL's, a library's.)
        let at = (at != 0).then_some(at)?;
        // (A 32-bit ARM entry point's Thumb bit.)
        Some(if self.arch() == Arch::Arm {
            at & !1
        } else {
            at
        })
    }

    /// `len` bytes of file data at `addr`. They must all be present in the
    /// file, in one section: memory-only (zero-fill) bytes have no file
    /// data, and objects have no addresses.
    pub fn bytes_at(&self, addr: u64, len: u64) -> Option<&'data [u8]> {
        match self {
            Image::Pe(pe) => pe::image_bytes_at(pe, addr, len),
            Image::CoffObject(o) => pe::object_bytes_at(o, addr, len),
            Image::Elf(image) => elf::bytes_at(image.elf(), None, addr, len),
            Image::ElfObject(o) => {
                elf::bytes_at(o.file().elf(), Some(o.section_addresses()), addr, len)
            }
            Image::MachO(image) => macho::bytes_at(image.macho(), addr, len),
            Image::MachOObject(o) => macho::bytes_at(o.macho(), addr, len),
            Image::Wasm(m) => wasm::bytes_at(m, addr, len),
        }
    }
}

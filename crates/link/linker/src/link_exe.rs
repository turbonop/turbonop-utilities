//! link.exe's own numbers: the release whose output this linker's is, as the
//! image, the PDB, the import library and the export object say it.

use turbonop_codeview::symbols::cpu;
use turbonop_coff::Machine;

/// The version: 14.52, build 37029.
pub const MAJOR: u16 = 14;
/// See [`MAJOR`].
pub const MINOR: u16 = 52;
/// See [`MAJOR`].
pub const BUILD: u16 = 37029;

/// A tool's `@comp.id`: its product's number, then its build.
const fn comp_id(product: u16, build: u16) -> u32 {
    (product as u32) << 16 | build as u32
}

/// The linker's own.
pub const LINKER_COMP_ID: u32 = comp_id(0x102, BUILD);

/// What an import library's descriptors say made them.
pub const IMPORT_LIBRARY_COMP_ID: u32 = comp_id(0x101, BUILD);

/// Its export object's: what it makes of an image's exports (its .edata,
/// and the .exp file), seen before every input.
pub const EXPORT_COMP_ID: u32 = comp_id(0x100, BUILD);

/// Its cvtres's: the object that makes of the `.res` files, seen before
/// every input.
pub const CVTRES_COMP_ID: u32 = comp_id(0xFF, BUILD);

/// What each `.res` file but one counts as, an embedded manifest one of
/// them.
pub const MERGED_RES_COMP_ID: u32 = comp_id(0x97, 0);

/// What an import object counts as.
pub const IMPORT_COMP_ID: u32 = comp_id(1, 0);

/// The products that are the C and C++ compilers of Visual Studio 2015 and
/// later.
const C_AND_CPP_COMPILERS: std::ops::RangeInclusive<u32> = 0x104..=0x109;

/// Whether an object's `@comp.id` is a C or C++ compiler's, of Visual
/// Studio 2015 or later.
pub fn is_c_or_cpp(comp_id: u32) -> bool {
    C_AND_CPP_COMPILERS.contains(&(comp_id >> 16))
}

/// The CPU a compiler record has for an image or object for `machine`.
pub fn codeview_cpu(machine: Machine) -> u16 {
    match machine {
        Machine::I386 => cpu::I80386,
        Machine::ARMNT => cpu::ARM_NT,
        Machine::ARM64 | Machine::ARM64EC | Machine::ARM64X => cpu::ARM64,
        _ => cpu::X64,
    }
}

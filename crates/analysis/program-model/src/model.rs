//! The size model of an image of any format, from its debug information
//! (see [`crate::builder`]): a PE image's with its PDB as SizeBench has it,
//! and every other's from its sections and what its debug information says
//! each compiland contributed (DWARF's units' ranges and variables).

use turbonop_core::Result;
use turbonop_debuginfo::DebugInfo;
use turbonop_image::{AnyImage, FileType, ImageView};

use crate::Model;
use crate::builder::{self, Identity, Origins};
use crate::pe::PeImage;

/// Whether `image` is linked, and `debug` its PDB.
fn is_pdbs(image: &AnyImage<'_>, debug: &DebugInfo<'_>) -> bool {
    // (An object's CodeView is read as a PDB, too.)
    image.pe().is_some() && image.kind() != FileType::Object && debug.pdb().is_some()
}

/// The model of `image` with `debug`.
///
/// # Errors
///
/// If the debug information is damaged.
pub fn model(image: &AnyImage<'_>, debug: &DebugInfo<'_>) -> Result<Model> {
    // (A .NET assembly's metadata says what each byte of it is.)
    if debug.clr().is_some() {
        return Ok(crate::clr::model(image)?.0);
    }
    let (origins, layout);
    if is_pdbs(image, debug) {
        origins = Origins::of(debug, Identity::ByName)?;
        layout = PeImage::read(image)?.layout(&origins.groups);
    } else {
        origins = Origins::of(debug, Identity::AsListed)?;
        layout = crate::layout::layout(image, debug)?;
    }
    Ok(builder::build(layout, &origins))
}

/// Why an image can't be analyzed.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Unsupported {
    /// The image holds managed (.NET) code, and its metadata wasn't read.
    Managed,
    /// The PDB is a `/DEBUG:FASTLINK` PDB, which leaves the symbols in the
    /// objects' PDBs.
    MinimalPdb,
    /// The PDB is not the image's.
    PdbMismatch,
    /// The debug information (DWARF) is not the image's.
    DebugMismatch,
}

impl std::fmt::Display for Unsupported {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Unsupported::Managed => {
                "the image contains managed (.NET) code, and its metadata, which says what is in it, can't be read"
            }
            Unsupported::MinimalPdb => "the PDB is a /DEBUG:FASTLINK PDB; relink with /DEBUG:FULL",
            Unsupported::PdbMismatch => "the PDB does not match the image",
            Unsupported::DebugMismatch => "the debug information does not match the image",
        })
    }
}

/// Checks that `image` and `debug` can be analyzed together.
pub fn check(image: &AnyImage<'_>, debug: &DebugInfo<'_>) -> std::result::Result<(), Unsupported> {
    let has_pdb = is_pdbs(image, debug);
    let ids = image.debug_ids();
    // (An image with its own DWARF names no other file; nor need it.)
    if !debug.is_none() && !ids.is_empty() && !ids.iter().any(|id| debug.matches(id)) {
        return Err(if has_pdb {
            Unsupported::PdbMismatch
        } else {
            Unsupported::DebugMismatch
        });
    }
    let managed = image.pe().is_some_and(|pe| {
        pe.data_directory(turbonop_pe_image::directory::COM_DESCRIPTOR)
            .is_some()
    });
    if managed && debug.clr().is_none() {
        return Err(Unsupported::Managed);
    }
    let linker = debug.linker_info().ok().flatten();
    if has_pdb && linker.is_some_and(|l| l.minimal) {
        return Err(Unsupported::MinimalPdb);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{NO_GROUP, Size};

    fn testdata(name: &str) -> Vec<u8> {
        std::fs::read(format!(
            "{}/../../../testdata/{name}",
            env!("CARGO_MANIFEST_DIR")
        ))
        .unwrap()
    }

    #[test]
    fn elf_sections_and_compile_units() {
        let data = testdata("elf/dwarf5-x86_64-linux-gnu");
        let image = AnyImage::parse(&data).unwrap();
        let debug = DebugInfo::parse(&data).unwrap();
        check(&image, &debug).unwrap();
        let m = model(&image, &debug).unwrap();
        let names: Vec<&str> = m.sections.iter().map(|s| s.name.as_str()).collect();
        assert!(
            names.contains(&".text") && names.contains(&".bss"),
            "{names:?}"
        );
        assert!(!names.iter().any(|n| n.starts_with(".debug")));
        assert!(m.sections.windows(2).all(|w| w[0].addr <= w[1].addr));
        assert!(
            m.sections
                .iter()
                .find(|s| s.name == ".text")
                .unwrap()
                .executable()
        );
        let bss = m.sections.iter().find(|s| s.name == ".bss").unwrap();
        assert_eq!(bss.size.file, 0);
        assert!(bss.writable());
        let cus: Vec<&str> = m.compilands.iter().map(|c| c.name.as_str()).collect();
        assert_eq!(cus, ["program.c", "second.c"]);
        // Every compile unit's code is in .text, charged to it; its data
        // in the sections that hold it.
        assert!(!m.pieces.is_empty());
        assert!(m.pieces.iter().all(|p| p.group == NO_GROUP));
        let text = names.iter().position(|n| *n == ".text").unwrap() as u32;
        let code: u64 = m
            .pieces
            .iter()
            .filter(|p| p.section == text)
            .map(|p| p.range.len)
            .sum();
        assert_eq!(code, 0x70 + 3 + 0x32 + 0x30 + 0x21);
        let bss_index = names.iter().position(|n| *n == ".bss").unwrap() as u32;
        assert!(m.pieces.iter().any(|p| p.section == bss_index));
    }

    /// The part of a section past its bytes in the file is in memory only,
    /// whichever flags the section has, and so are the variables in it.
    #[test]
    fn a_sections_end_can_be_zero_filled() {
        let mut data = testdata("mingw/program.exe");
        let header = data.windows(8).position(|w| w == b".data\0\0\0").unwrap();
        data[header + 16..header + 20].copy_from_slice(&8u32.to_le_bytes());
        let image = AnyImage::parse(&data).unwrap();
        let debug = DebugInfo::parse(&data).unwrap();
        let m = model(&image, &debug).unwrap();
        let section = m.sections.iter().position(|s| s.name == ".data").unwrap() as u32;
        assert_eq!(m.sections[section as usize].size.file, 8);
        let by = m.totals(|p| (p.section == section).then_some(()));
        assert_eq!(by[&()].size, Size::new(8, 16));
        let symbols = crate::symbols::build(&image, &debug, &m).unwrap();
        let at = m.sections[section as usize].addr;
        let table = symbols.iter().find(|s| s.addr == at).unwrap();
        assert_eq!(table.size, Size::new(8, 16), "{table:?}");
    }

    /// A stripped PDB has no COFF groups, but its contributions, and so what
    /// each object has, and how long its publics are.
    #[test]
    fn a_stripped_pdb_has_its_objects() {
        let data = testdata("lines/stripped.exe");
        let pdb = testdata("lines/stripped.pdb");
        let image = AnyImage::parse(&data).unwrap();
        let debug = DebugInfo::parse(&pdb).unwrap();
        let m = model(&image, &debug).unwrap();
        assert!(!m.has_named_groups());
        let object = m
            .compilands
            .iter()
            .position(|c| c.name.ends_with("stripped.obj"))
            .unwrap() as u32;
        let code = m.totals(|p| (p.compiland == object && p.section == 0).then_some(()));
        assert_eq!(code[&()].size, Size::new(0x15 + 0x33, 0x15 + 0x33));
        let symbols = crate::symbols::build(&image, &debug, &m).unwrap();
        let add = symbols.iter().find(|s| s.name.contains("add(")).unwrap();
        assert_eq!(add.size, Size::new(0x15, 0x15));
    }

    #[test]
    fn macho_sections_are_named_by_segment() {
        let data = testdata("macho/program-arm64");
        let image = AnyImage::parse(&data).unwrap();
        let dsym = testdata("macho/program-arm64.dwarf");
        let debug = DebugInfo::parse(&dsym).unwrap();
        check(&image, &debug).unwrap();
        let m = model(&image, &debug).unwrap();
        let names: Vec<&str> = m.sections.iter().map(|s| s.name.as_str()).collect();
        assert!(names.contains(&"__TEXT,__text"), "{names:?}");
        assert!(names.contains(&"__DATA,__data"), "{names:?}");
        assert!(!m.pieces.is_empty());
        // Another file's debug information doesn't go with it.
        let other = testdata("macho/program-x86_64.dwarf");
        let other = DebugInfo::parse(&other).unwrap();
        assert_eq!(check(&image, &other), Err(Unsupported::DebugMismatch));
    }
}

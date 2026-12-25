//! The size model of an image of any format, from its debug information
//! (see [`crate::builder`]): what that says each compiland contributed (a
//! PDB's section contributions, DWARF's units' ranges and variables), where
//! the image has it. A PE image's with its PDB is as SizeBench has it.

use turbonop_core::Result;
use turbonop_debuginfo::DebugInfo;
use turbonop_image::{AnyImage, FileType, ImageView};

use crate::Model;
use crate::builder::{self, Identity, Origins};
use crate::pe::PeImage;

/// Whether `image` is a PE image (linked: an object is laid out by nothing).
fn is_pe(image: &AnyImage<'_>) -> bool {
    image.pe().is_some() && image.kind() != FileType::Object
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
    // (An object's CodeView is read as a PDB, too.)
    let has_pdb = is_pe(image) && debug.pdb().is_some();
    let identity = if debug.native_aot().is_some() {
        Identity::ByNameInCase
    } else if has_pdb {
        Identity::ByName
    } else {
        Identity::AsListed
    };
    let origins = Origins::of(debug, identity)?;
    let layout = if is_pe(image) {
        let mut pe = PeImage::read(image)?;
        if !has_pdb {
            pe.leave_out_debug_sections();
        }
        pe.layout(&origins.groups)
    } else {
        crate::layout::layout(image, debug)?
    };
    let mut model = builder::build(layout, &origins);
    if identity == Identity::AsListed {
        crate::libraries::from_debug_map(image, &mut model);
    }
    Ok(model)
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
    let has_pdb = is_pe(image) && debug.pdb().is_some();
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
    // (A mixed image's PDB: see `clr::with_managed`.)
    if managed && debug.clr().is_none() && !(has_pdb && crate::clr::is_mixed(image)) {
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

    /// A PE image is laid out the same whether a PDB or DWARF says what is
    /// in it: its sections as their headers have them, `.reloc` too, but not
    /// its DWARF; each `.pdata` entry is its function's compiland's.
    #[test]
    fn a_pe_image_with_dwarf() {
        let data = testdata("mingw/unwound.exe");
        let image = AnyImage::parse(&data).unwrap();
        let debug = DebugInfo::parse(&data).unwrap();
        let m = model(&image, &debug).unwrap();
        let sections: Vec<(&str, Size, u64)> = m
            .sections
            .iter()
            .map(|s| (s.name.as_str(), s.size, s.vm_padding))
            .collect();
        // (As `dump --headers` has them.)
        let want = [
            (".text", Size::new(0x200, 0xC1), 0x1000 - 0xC1),
            (".rdata", Size::new(0x200, 0x38), 0x1000 - 0x38),
            (".buildid", Size::new(0x200, 0x35), 0x1000 - 0x35),
            (".data", Size::new(0x200, 0x410), 0x1000 - 0x410),
            (".pdata", Size::new(0x200, 0x24), 0x1000 - 0x24),
            (".reloc", Size::new(0x200, 0xC), 0x1000 - 0xC),
        ];
        assert_eq!(sections, want);
        // Of the three functions, one is unwound.c's and two frames.c's.
        let entries = |unit: &str| {
            let unit = m.compilands.iter().position(|c| c.name.ends_with(unit));
            let unit = unit.unwrap() as u32;
            let pdata = m.totals(|p| (p.compiland == unit && p.section == 4).then_some(()));
            pdata[&()].size
        };
        assert_eq!(entries("unwound.c"), Size::new(12, 12));
        assert_eq!(entries("frames.c"), Size::new(24, 24));
        // Nobody has more than there is.
        for (s, t) in m.totals(|p| Some(p.section)) {
            let all = m.sections[s as usize].size;
            assert!(t.size.file <= all.file && t.size.vm <= all.vm, "{s}");
        }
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

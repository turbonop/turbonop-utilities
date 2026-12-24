//! The size model of an image of any format: its loaded sections, and the
//! compilands that contributed to them, as its debug information says.
//!
//! PE images have their own model ([`crate::pe`]): COFF groups, the
//! tables the headers locate, `.pdata` charged to the code it describes,
//! all as SizeBench has them. Other formats' models have no groups: their
//! pieces are the debug information's contributions (DWARF's compile
//! units' ranges), in the sections that hold them.

use turbonop_hash::Map as HashMap;

use turbonop_core::Result;
use turbonop_debuginfo::DebugInfo;
use turbonop_image::{AnyImage, FileType, ImageView, SectionFlags};

use crate::builder::{self, Identity, Origins};
use crate::pe::PeImage;
use crate::range::Range;
use crate::{Compiland, Library, Model, NO_GROUP, Piece, Section, Size};

/// The model of `image` with `debug`: a PE image's with its PDB as
/// SizeBench has it ([`crate::pe`]); every other's (a PE image's with
/// DWARF, as MinGW builds one, and a COFF object's, its CodeView read as
/// a PDB, too) from its sections and its debug information's
/// contributions.
pub fn model(image: &AnyImage<'_>, debug: &DebugInfo<'_>) -> Result<Model> {
    if image.pe().is_some() && image.kind() != FileType::Object && debug.pdb().is_some() {
        let origins = Origins::of(debug, Identity::ByName)?;
        let layout = PeImage::read(image)?.layout(&origins.groups);
        return Ok(builder::build(layout, &origins));
    }
    build(image, debug)
}

/// Why an image can't be analyzed.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Unsupported {
    /// The image holds managed (.NET) code.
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
            Unsupported::Managed => "the image contains managed code",
            Unsupported::MinimalPdb => "the PDB is a /DEBUG:FASTLINK PDB; relink with /DEBUG:FULL",
            Unsupported::PdbMismatch => "the PDB does not match the image",
            Unsupported::DebugMismatch => "the debug information does not match the image",
        })
    }
}

/// Checks that `image` and `debug` can be analyzed together.
pub fn check(image: &AnyImage<'_>, debug: &DebugInfo<'_>) -> std::result::Result<(), Unsupported> {
    if image.pe().is_some_and(|pe| {
        pe.data_directory(turbonop_pe_image::directory::COM_DESCRIPTOR)
            .is_some()
    }) {
        return Err(Unsupported::Managed);
    }
    let has_pdb = debug.pdb().is_some() && image.kind() != FileType::Object;
    let ids = image.debug_ids();
    // (An image with its own DWARF names no other file; nor need it.)
    if !debug.is_none() && !ids.is_empty() && !ids.iter().any(|id| debug.matches(id)) {
        return Err(if has_pdb {
            Unsupported::PdbMismatch
        } else {
            Unsupported::DebugMismatch
        });
    }
    let linker = debug.linker_info().ok().flatten();
    if has_pdb && linker.is_some_and(|l| l.minimal) {
        return Err(Unsupported::MinimalPdb);
    }
    Ok(())
}

/// The sections' names: a Mach-O section's with its segment's
/// (`__TEXT,__text`, as bloaty and Apple's tools name them), others' as
/// they are; duplicates numbered.
fn section_names(image: &AnyImage<'_>) -> Vec<String> {
    let macho = image.format() == turbonop_image::Format::MachO;
    let mut names: Vec<String> = image
        .sections()
        .iter()
        .map(|s| {
            if macho {
                format!(
                    "{},{}",
                    String::from_utf8_lossy(s.segment),
                    String::from_utf8_lossy(s.name)
                )
            } else {
                String::from_utf8_lossy(s.name).into_owned()
            }
        })
        .collect();
    let mut seen: HashMap<String, u32> = HashMap::default();
    for n in &mut names {
        let count = seen.entry(n.clone()).or_insert(0);
        *count += 1;
        if *count > 1 {
            *n = format!("{n} ({count})");
        }
    }
    names
}

/// A WebAssembly module's `.bss`: from the first variable in its memory
/// (at [`turbonop_image::WASM_MEMORY`]) that is in no section to past
/// the last, if there are any, and none of `sections` overlaps them.
fn wasm_bss(sections: &[Section], debug: &DebugInfo<'_>) -> Result<Option<Section>> {
    use turbonop_debuginfo::SymbolKind as DebugKind;
    let within = |a: u64| {
        sections
            .iter()
            .any(|s| a >= s.addr && a - s.addr < s.size.vm)
    };
    let mut range: Option<(u64, u64)> = None;
    for s in debug.symbols()? {
        if s.kind != DebugKind::Data
            || s.thread_local
            || s.addr < turbonop_image::WASM_MEMORY
            || within(s.addr)
        {
            continue;
        }
        let end = s.addr.saturating_add(s.size.unwrap_or(0).max(1));
        range = Some(range.map_or((s.addr, end), |(a, b)| (a.min(s.addr), b.max(end))));
    }
    let Some((start, end)) = range else {
        return Ok(None);
    };
    if sections
        .iter()
        .any(|s| s.addr < end && start < s.addr.saturating_add(s.size.vm))
    {
        return Ok(None);
    }
    Ok(Some(Section {
        name: ".bss".to_string(),
        addr: start,
        size: Size::new(0, end - start),
        vm_padding: 0,
        characteristics: 11,
        flags: SectionFlags(
            SectionFlags::READ | SectionFlags::WRITE | SectionFlags::DATA | SectionFlags::ZERO_FILL,
        ),
    }))
}

/// The pieces of `compiland`'s contribution at `addr` to an image without
/// groups: its bytes in the file, and those past the end of its section's
/// there, which are only in memory. None is past its section's end.
pub(crate) fn in_sections(
    sections: &[Section],
    addr: u64,
    size: u64,
    compiland: u32,
) -> impl Iterator<Item = Piece> {
    let section = crate::section_at(sections, addr);
    section.into_iter().flat_map(move |i| {
        let s = &sections[i];
        let end = s.addr.saturating_add(s.size.vm);
        let size = size.min(end.saturating_sub(addr));
        let file = s.file_len(addr).min(size);
        let parts = [
            Range::new(addr, file, false),
            Range::new(addr.saturating_add(file), size - file, true),
        ];
        parts
            .into_iter()
            .filter(|r| r.len > 0)
            .map(move |range| Piece {
                range,
                compiland,
                section: u32::try_from(i).unwrap_or(u32::MAX),
                group: NO_GROUP,
            })
    })
}

/// Builds the model of a non-PE image from its sections and `debug`.
pub fn build(image: &AnyImage<'_>, debug: &DebugInfo<'_>) -> Result<Model> {
    let names = section_names(image);
    let linked = image.kind() != FileType::Object;
    // (An object's sections at 0 aren't laid out, but a WebAssembly
    // object's code is at its offsets, from 0, as a module's is.)
    let wasm = image.wasm().is_some();
    let mut sections: Vec<Section> = image
        .sections()
        .iter()
        .zip(names)
        .filter(|(s, _)| {
            s.vm_size > 0
                && !s.flags.contains(SectionFlags::NOT_LOADED)
                && (linked || s.address != 0 || (wasm && s.flags.contains(SectionFlags::CODE)))
        })
        .map(|(s, name)| Section {
            name,
            addr: s.address,
            size: Size::new(s.file_size.min(s.vm_size), s.vm_size),
            vm_padding: 0,
            characteristics: s.raw_flags,
            flags: s.flags,
        })
        .collect();
    // A WebAssembly module's zeroed data (`.bss`), without shared memory,
    // is in no segment (memory starts zeroed), and only its debug
    // information's variables say where.
    if wasm
        && linked
        && !sections.iter().any(|s| s.name.starts_with(".bss"))
        && let Some(bss) = wasm_bss(&sections, debug)?
    {
        sections.push(bss);
    }
    sections.sort_by_key(|s| s.addr);

    // The compilands as the debug information lists them, and their
    // libraries as it names them: a Mach-O debug map's archives (its
    // objects linked directly, and other formats' compilands, in none).
    let mut libraries = vec![Library {
        name: String::new(),
    }];
    let mut library_index: HashMap<String, u32> = HashMap::default();
    library_index.insert(String::new(), 0);
    let compilands: Vec<Compiland> = debug
        .compilands()?
        .into_iter()
        .map(|c| {
            let library = *library_index.entry(c.library.clone()).or_insert_with(|| {
                libraries.push(Library { name: c.library });
                u32::try_from(libraries.len() - 1).unwrap_or(u32::MAX)
            });
            Compiland {
                name: c.name,
                library,
            }
        })
        .collect();

    let mut pieces = Vec::new();
    for c in debug.contributions()? {
        if c.size == 0 || c.compiland as usize >= compilands.len() {
            continue;
        }
        pieces.extend(in_sections(&sections, c.addr, c.size, c.compiland));
    }
    pieces.sort_by_key(|p| (p.range.addr, p.range.len, p.compiland));
    Ok(Model {
        arch: Some(image.arch()),
        sections,
        groups: Vec::new(),
        libraries,
        compilands,
        pieces,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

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

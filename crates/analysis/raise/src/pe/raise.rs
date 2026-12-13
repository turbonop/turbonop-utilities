//! An x64 PE image raised into a module, from its PDB's contributions,
//! symbols, and FIXUP stream.

use alloc::borrow::Cow;
use alloc::collections::BTreeMap;
use alloc::vec;
use alloc::vec::Vec;

use turbonop_coff::Machine;
use turbonop_coff::section_characteristics as scn;
use turbonop_core::Rva;
use turbonop_isa::{Certainty, Label, Part, Reference, Referent, Relation, SectionId, SymbolId};
use turbonop_isa_any::{AnyIsa, Config};
use turbonop_isa_code::{Data, DataField, DataReference};
use turbonop_pdb::fixup::Fixup;
use turbonop_pe_image::load_config::{Field, field, guard_flags};
use turbonop_pe_image::relocation::base_relocation_type;
use turbonop_pe_image::{ImageFile, directory, model};

use super::debug::{Debug, DebugSymbolKind};
use super::value::{Places, in_width, relocation_value};
use super::{
    DirectoryFormat, ImageFormat, OutputContents, OutputSection, PieceFormat, Sort, SortedTable,
    SymbolFormat, SymbolKind,
};
use crate::code::{self, CodeSection, KindChoice, Located, bias};
use crate::error::{ImageProblem, RaiseError, Unsupported};
use crate::module::{
    Binding, Contents, Definition, FormatData, Module, Section, SectionKind, Symbol, Uninitialized,
};
use crate::relocation::{self, Mapping, RelocationMap};

/// The image `data`, with what its PDB says (`debug`), as a module: tier A
/// of docs/raising-images.md.
///
/// # Errors
///
/// [`RaiseError`]: the image doesn't read; it is one this doesn't raise
/// ([`Unsupported`]: not x64, no FIXUP stream, `/clr`, hybrid, dynamic
/// relocations, XFG); or a check fails, at an RVA ([`ImageProblem`]): a
/// base relocation with no absolute reference, a site that doesn't hold
/// its target plus an addend in the image, a PC-relative operand leaving
/// its piece with no reference, a table disagreeing with FIXUP, or
/// contributions, sites, or targets where no piece is.
pub fn raise<'data>(data: &'data [u8], debug: &Debug<'data>) -> Result<Module<'data>, RaiseError> {
    let file = ImageFile::parse(data)?;
    let image = model::Image::parse(data)?;
    let machine = Machine(image.headers.machine);
    if machine != Machine::AMD64 {
        return Err(RaiseError::Unsupported(Unsupported::Machine(machine)));
    }
    if debug.machine != 0 && debug.machine != machine.0 {
        return Err(RaiseError::Unsupported(Unsupported::DebugMachine(Machine(
            debug.machine,
        ))));
    }
    let fixups = debug
        .fixups
        .as_ref()
        .ok_or(RaiseError::Unsupported(Unsupported::NoFixups))?;
    refuse(&file, &image)?;
    let map = relocation::coff(machine).ok_or(RaiseError::Machine(machine))?;
    let isa =
        AnyIsa::new(machine.arch(), &Config::default()).ok_or(RaiseError::Machine(machine))?;

    let layout = Layout::new(&image, &file, debug)?;
    let mut references = layout.fixups(fixups, map)?;
    layout.check_base_relocations(&file, &references)?;
    layout.tables(&file, &mut references)?;
    references.sort_by_key(|r| r.site);
    for pair in references.windows(2) {
        if pair[1].site < pair[0].site + pair[0].width {
            return Err(image_error(pair[1].site, ImageProblem::FieldsOverlap));
        }
    }
    layout.raise(image, &file, debug, references, map, isa)
}

/// Refuses images this doesn't raise.
fn refuse(file: &ImageFile<'_>, image: &model::Image<'_>) -> Result<(), RaiseError> {
    let directory = |index: usize| image.directories.get(index).copied().unwrap_or_default();
    if directory(directory::COM_DESCRIPTOR).address != 0 {
        return Err(RaiseError::Unsupported(Unsupported::Clr));
    }
    if let Some(config) = file.load_config() {
        let set = |f| config.get(f).is_some_and(|v| v != 0);
        if set(field::CHPE_METADATA_POINTER) {
            return Err(RaiseError::Unsupported(Unsupported::Hybrid));
        }
        if set(field::DYNAMIC_VALUE_RELOC_TABLE)
            || set(field::DYNAMIC_VALUE_RELOC_TABLE_OFFSET)
            || set(field::DYNAMIC_VALUE_RELOC_TABLE_SECTION)
        {
            return Err(RaiseError::Unsupported(Unsupported::DynamicRelocations));
        }
        if config.guard_flags() & guard_flags::XFG_ENABLED != 0 {
            return Err(RaiseError::Unsupported(Unsupported::Xfg));
        }
    }
    Ok(())
}

fn image_error(rva: u32, problem: ImageProblem) -> RaiseError {
    RaiseError::Image { rva, problem }
}

/// A length within an image, as a 32-bit number (an image is under 4 GB).
fn len32(n: usize) -> u32 {
    u32::try_from(n).unwrap_or(u32::MAX)
}

/// `value` rounded up to `alignment` (a power of two, or 0 or 1).
pub(super) fn align_up(value: u32, alignment: u32) -> u32 {
    if alignment <= 1 {
        value
    } else {
        value.div_ceil(alignment) * alignment
    }
}

/// An output section of the image being raised.
struct Output<'data> {
    rva: u32,
    /// How far it extends in memory.
    extent: u32,
    /// Its bytes in the file.
    bytes: &'data [u8],
    characteristics: u32,
    fill: u8,
    contents: OutputContents,
}

impl Output<'_> {
    /// Whether its bytes `from..to` are padding before a piece of
    /// `alignment`: the fill, as many as reach the alignment. (Bytes the
    /// file doesn't hold are zero.)
    fn padding(&self, from: u32, to: u32, alignment: u32) -> bool {
        let held = len32(self.bytes.len());
        align_up(self.rva + from, alignment) == self.rva + to
            && (to <= held || self.fill == 0)
            && self.bytes[from.min(held) as usize..to.min(held) as usize]
                .iter()
                .all(|&b| b == self.fill)
    }
}

/// A piece: a contribution, or bytes none covers.
#[derive(Clone, Copy, Debug)]
struct Piece {
    output: u16,
    rva: u32,
    size: u32,
    alignment: u32,
    characteristics: u32,
    module: Option<u16>,
}

impl Piece {
    fn end(&self) -> u32 {
        self.rva + self.size
    }
}

/// A reference found in the image: from FIXUP, or from a table the format
/// defines.
#[derive(Clone, Copy, Debug)]
struct Found {
    /// Its field's RVA.
    site: u32,
    /// Its field's size.
    width: u32,
    /// The RVA of what it names (without the addend).
    target: u32,
    /// Its addend, as an object's bytes would hold it.
    addend: i64,
    /// Its relation, and its type's mapping where it has one.
    relation: Relation,
    mapping: Option<&'static Mapping>,
    /// The FIXUP record's type and flags; 0 for a table's.
    kind: u16,
    flags: u16,
    /// Its target is a range's end: it belongs to the piece before.
    end: bool,
    /// For a difference, the RVA it is from.
    from: Option<u32>,
}

/// The image's pieces, and where things are.
struct Layout<'data> {
    outputs: Vec<Output<'data>>,
    /// The pieces, by RVA.
    pieces: Vec<Piece>,
    base: u64,
    size_of_image: u32,
    /// The file's length: no piece the file holds only part of is made
    /// whole (with zeros) past this many bytes more.
    file_size: usize,
    /// The base relocations' section, if the image has them.
    relocatable: bool,
    /// The POGO entry's groups: (RVA, size, name).
    groups: Vec<(u32, u32, &'data [u8])>,
}

impl Places for Layout<'_> {
    fn base(&self) -> u64 {
        self.base
    }

    fn section_of(&self, rva: u32) -> Option<(u16, u32)> {
        let k = self
            .outputs
            .iter()
            .position(|o| o.rva <= rva && rva < o.rva + o.extent.max(1))?;
        Some((u16::try_from(k + 1).ok()?, self.outputs[k].rva))
    }

    fn file_offset(&self, _rva: u32) -> Option<u32> {
        None
    }
}

impl<'data> Layout<'data> {
    /// The image's output sections and pieces.
    fn new(
        image: &model::Image<'data>,
        file: &ImageFile<'data>,
        debug: &Debug<'_>,
    ) -> Result<Self, RaiseError> {
        let relocations = image
            .directories
            .get(directory::BASERELOC)
            .copied()
            .unwrap_or_default();
        let mut outputs: Vec<Output<'data>> = image
            .sections
            .iter()
            .map(|s| {
                let code = s.characteristics & (scn::CNT_CODE | scn::MEM_EXECUTE) != 0;
                let bytes: &'data [u8] = match &s.data {
                    Cow::Borrowed(b) => b,
                    Cow::Owned(_) => &[],
                };
                Output {
                    rva: s.virtual_address,
                    extent: s.extent(),
                    bytes: &bytes[..bytes.len().min(s.extent() as usize)],
                    characteristics: s.characteristics,
                    fill: if code { 0xCC } else { 0 },
                    contents: OutputContents::Pieces,
                }
            })
            .collect();

        // Each output section's contributions, sorted.
        let mut contributions: Vec<Vec<(u32, u32, u32, u16)>> = vec![Vec::new(); outputs.len()];
        for c in &debug.contributions {
            if c.size == 0 {
                continue;
            }
            let k = usize::from(c.section);
            let Some(o) = k.checked_sub(1).and_then(|k| outputs.get(k)) else {
                return Err(image_error(c.offset, ImageProblem::ContributionOutside));
            };
            if c.offset
                .checked_add(c.size)
                .is_none_or(|end| end > o.extent)
            {
                return Err(image_error(
                    o.rva.wrapping_add(c.offset),
                    ImageProblem::ContributionOutside,
                ));
            }
            contributions[k - 1].push((c.offset, c.size, c.characteristics, c.module));
        }

        // The base relocations: an output section of their own. link.exe
        // records no contribution there; turbonop-link records one, the
        // linker's, that is exactly the table.
        if relocations.address != 0 {
            let k = outputs
                .iter()
                .position(|o| o.rva == relocations.address)
                .filter(|&k| {
                    relocations.size <= outputs[k].extent
                        && match contributions[k].as_slice() {
                            [] => true,
                            [(0, size, _, _)] => *size == relocations.size,
                            _ => false,
                        }
                })
                .ok_or(RaiseError::Unsupported(Unsupported::BaseRelocations))?;
            outputs[k].contents = OutputContents::BaseRelocations;
            contributions[k].clear();
        }

        let mut pieces = Vec::new();
        for (k, (o, list)) in outputs.iter().zip(&mut contributions).enumerate() {
            if o.contents == OutputContents::BaseRelocations {
                continue;
            }
            let output = u16::try_from(k).unwrap_or(u16::MAX);
            list.sort_by_key(|c| c.0);
            let gap = |pieces: &mut Vec<Piece>, from: u32, to: u32| {
                pieces.push(Piece {
                    output,
                    rva: o.rva + from,
                    size: to - from,
                    alignment: 1,
                    characteristics: o.characteristics,
                    module: None,
                });
            };
            let mut cursor = 0u32;
            for &(offset, size, characteristics, module) in list.iter() {
                if offset < cursor {
                    return Err(image_error(
                        o.rva + offset,
                        ImageProblem::ContributionsOverlap,
                    ));
                }
                let rva = o.rva + offset;
                // Its alignment, as far as its place bears it out.
                let mut alignment = scn::alignment(characteristics).unwrap_or(1);
                if rva % alignment != 0 {
                    alignment = 1 << rva.trailing_zeros();
                }
                if offset > cursor && !o.padding(cursor, offset, alignment) {
                    // (An empty section the PDB doesn't list, an
                    // object's `.text$mn` most often, aligned it further:
                    // the least alignment, up to 16, that the padding
                    // reaches.)
                    match (1..=4)
                        .map(|k| 1u32 << k)
                        .find(|&a| a > alignment && o.padding(cursor, offset, a))
                    {
                        Some(further) => alignment = further,
                        None => gap(&mut pieces, cursor, offset),
                    }
                }
                pieces.push(Piece {
                    output,
                    rva,
                    size,
                    alignment,
                    characteristics,
                    module: Some(module),
                });
                cursor = offset + size;
            }
            if cursor < o.extent {
                gap(&mut pieces, cursor, o.extent);
            }
        }

        let groups = file
            .debug_entries()
            .find_map(|e| e.pogo())
            .map(|p| p.groups().map(|g| (g.rva.get(), g.size, g.name)).collect())
            .unwrap_or_default();
        Ok(Layout {
            outputs,
            pieces,
            base: image.headers.image_base,
            size_of_image: image.headers.size_of_image,
            file_size: file.data().len(),
            relocatable: relocations.address != 0,
            groups,
        })
    }

    /// The piece holding `rva`, by index.
    fn piece_holding(&self, rva: u32) -> Option<usize> {
        let k = self
            .pieces
            .partition_point(|p| p.rva <= rva)
            .checked_sub(1)?;
        (rva < self.pieces[k].end()).then_some(k)
    }

    /// Where `rva` is, as a target: the piece holding it, or the piece it
    /// ends; and its offset there.
    fn place(&self, rva: u32) -> Option<(usize, u32)> {
        if let Some(k) = self.piece_holding(rva) {
            return Some((k, rva - self.pieces[k].rva));
        }
        let k = self.pieces.partition_point(|p| p.end() < rva);
        let p = self.pieces.get(k)?;
        (p.end() == rva).then_some((k, p.size))
    }

    /// Where a range's end `rva` is: the last piece starting before it,
    /// and how far past that piece's start (past its end, where the range
    /// takes in the padding after it).
    fn end_place(&self, rva: u32) -> Option<(usize, u32)> {
        let k = self
            .pieces
            .partition_point(|p| p.rva < rva)
            .checked_sub(1)?;
        let p = &self.pieces[k];
        let section = &self.outputs[usize::from(p.output)];
        (rva <= section.rva + section.extent).then_some((k, rva - p.rva))
    }

    /// The bytes of `piece` the file holds (fewer than its size where the
    /// rest is zero-fill).
    fn held(&self, piece: &Piece) -> &'data [u8] {
        let o = &self.outputs[usize::from(piece.output)];
        let start = (piece.rva - o.rva) as usize;
        let end = start + piece.size as usize;
        o.bytes
            .get(start.min(o.bytes.len())..end.min(o.bytes.len()))
            .unwrap_or(&[])
    }

    /// The FIXUP records as references, their addends read from the
    /// bytes, checked.
    fn fixups(
        &self,
        fixups: &[Fixup],
        map: &'static RelocationMap,
    ) -> Result<Vec<Found>, RaiseError> {
        let mut sorted: Vec<Fixup> = fixups.to_vec();
        sorted.sort_unstable_by_key(|f| (f.site, f.kind, f.target, f.flags));
        sorted.dedup();
        let mut out = Vec::with_capacity(sorted.len());
        for f in sorted {
            let mapping = map
                .mapping(f.kind)
                .ok_or_else(|| image_error(f.site, ImageProblem::FixupType(f.kind)))?;
            let width = mapping.addend.width();
            let k = self
                .piece_holding(f.site)
                .filter(|&k| f.site + width <= self.pieces[k].end())
                .ok_or_else(|| image_error(f.site, ImageProblem::SiteOutside))?;
            let piece = &self.pieces[k];
            let held = self.held(piece);
            let at = (f.site - piece.rva) as usize;
            let bytes = held
                .get(at..at + width as usize)
                .ok_or_else(|| image_error(f.site, ImageProblem::SiteUninitialized))?;
            let value = mapping
                .addend
                .read(bytes)
                .ok_or_else(|| image_error(f.site, ImageProblem::SiteValue))?;
            let expected = relocation_value(mapping, f.target, f.site, self)
                .ok_or_else(|| image_error(f.site, ImageProblem::FixupType(f.kind)))?;
            let addend = in_width(value.wrapping_sub(expected), width);
            // The cross-check: what it points at is in the image.
            if mapping.relation != Relation::SectionIndex {
                let points = i64::from(f.target) + addend;
                if !(0..=i64::from(self.size_of_image)).contains(&points) {
                    return Err(image_error(f.site, ImageProblem::SiteValue));
                }
            }
            out.push(Found {
                site: f.site,
                width,
                target: f.target,
                addend,
                relation: mapping.relation,
                mapping: Some(mapping),
                kind: f.kind,
                flags: f.flags,
                end: false,
                from: None,
            });
        }
        Ok(out)
    }

    /// The cross-check: every base relocation's site holds an absolute
    /// reference of its width, and (in a relocatable image) every absolute
    /// reference has a base relocation.
    fn check_base_relocations(
        &self,
        file: &ImageFile<'_>,
        references: &[Found],
    ) -> Result<(), RaiseError> {
        let mut sites: Vec<(u32, u8)> = Vec::new();
        for r in file.base_relocations() {
            match r.kind {
                base_relocation_type::ABSOLUTE => {}
                base_relocation_type::DIR64 | base_relocation_type::HIGHLOW => {
                    sites.push((r.rva.get(), r.kind));
                }
                kind => {
                    return Err(RaiseError::Unsupported(Unsupported::BaseRelocationType(
                        kind,
                    )));
                }
            }
        }
        sites.sort_unstable();
        for &(site, kind) in &sites {
            let width = if kind == base_relocation_type::DIR64 {
                8
            } else {
                4
            };
            let k = references.partition_point(|r| r.site < site);
            if !references
                .get(k)
                .is_some_and(|r| r.site == site && absolute(r) && r.width == width)
            {
                return Err(image_error(site, ImageProblem::BaseRelocationUnaccounted));
            }
        }
        if self.relocatable {
            for r in references.iter().filter(|r| absolute(r)) {
                if sites.binary_search_by_key(&r.site, |s| s.0).is_err() {
                    return Err(image_error(r.site, ImageProblem::NoBaseRelocation));
                }
            }
        }
        Ok(())
    }

    /// References from the tables the format defines that FIXUP doesn't
    /// cover: the debug directory's entries, exports, resources, the
    /// guard tables' entries. Where FIXUP has a record at the same site,
    /// the two must agree.
    fn tables(&self, file: &ImageFile<'_>, references: &mut Vec<Found>) -> Result<(), RaiseError> {
        references.sort_by_key(|r| r.site);
        let fixed = references.len();
        let mut add = |site: u32, value: u32, relation: Relation| -> Result<(), RaiseError> {
            let found = &references[..fixed];
            let k = found.partition_point(|r| r.site < site);
            if let Some(r) = found.get(k).filter(|r| r.site == site) {
                let agrees = relation == Relation::FileOffset
                    || i64::from(r.target) + r.addend == i64::from(value);
                return if agrees {
                    Ok(())
                } else {
                    Err(image_error(site, ImageProblem::TableDisagrees))
                };
            }
            if value == 0 {
                return Ok(());
            }
            references.push(Found {
                site,
                width: 4,
                target: value,
                addend: 0,
                relation,
                mapping: None,
                kind: 0,
                flags: 0,
                end: false,
                from: None,
            });
            Ok(())
        };
        // A group's size: the distance from its start to its end.
        let mut sizes: Vec<Found> = Vec::new();
        let read32 = |rva: u32| -> Option<u32> {
            let b = file.bytes_at_rva(Rva(rva), 4).ok()?;
            Some(u32::from_le_bytes(b.try_into().ok()?))
        };
        // A table of `count` entries of `stride` bytes at `rva`, which the
        // file must hold: what bounds each loop below by the input, never
        // by a count or size a header declares.
        let held = |rva: u32, count: u64, stride: u32| -> Result<&[u8], RaiseError> {
            let outside = || image_error(rva, ImageProblem::DirectoryOutside);
            let size = count
                .checked_mul(u64::from(stride))
                .and_then(|n| u32::try_from(n).ok())
                .ok_or_else(outside)?;
            if size == 0 {
                return Ok(&[]);
            }
            file.bytes_at_rva(Rva(rva), size).map_err(|_| outside())
        };

        // The debug directory: each entry's data, by RVA and file offset.
        if let Some(d) = file.data_directory(directory::DEBUG) {
            let start = d.virtual_address.get();
            let count = if start == 0 { 0 } else { d.size.get() / 28 };
            held(start, u64::from(count), 28)?;
            for i in 0..count {
                let entry = start + 28 * i;
                let (Some(address), Some(pointer)) = (read32(entry + 20), read32(entry + 24))
                else {
                    continue;
                };
                if address == 0 {
                    continue;
                }
                add(entry + 20, address, Relation::ImageRelative)?;
                if file.rva_to_offset(Rva(address)) == Some(u64::from(pointer)) {
                    add(entry + 24, address, Relation::FileOffset)?;
                }
                // The POGO entry's COFF groups: each one's start and size.
                if read32(entry + 12) == Some(turbonop_pe_image::debug_type::POGO) {
                    let size = read32(entry + 16).unwrap_or(0);
                    let data = held(address, u64::from(size), 1)?;
                    let word = |at: u32| -> u32 {
                        let at = at as usize;
                        u32::from_le_bytes([data[at], data[at + 1], data[at + 2], data[at + 3]])
                    };
                    let mut at = 4u32;
                    while at.saturating_add(8) < size {
                        let (rva, length) = (word(at), word(at + 4));
                        add(address + at, rva, Relation::ImageRelative)?;
                        if length != 0 {
                            sizes.push(Found {
                                site: address + at + 4,
                                width: 4,
                                target: rva.wrapping_add(length),
                                addend: 0,
                                relation: Relation::Difference(Referent::Image),
                                mapping: None,
                                kind: 0,
                                flags: 0,
                                end: true,
                                from: Some(rva),
                            });
                        }
                        // (The name, NUL-terminated, padded to 4 bytes.)
                        let name = data[at as usize + 8..]
                            .iter()
                            .position(|&c| c == 0)
                            .ok_or_else(|| {
                                image_error(address + at, ImageProblem::DirectoryOutside)
                            })?;
                        at += 8 + (u32::try_from(name).unwrap_or(u32::MAX) + 4) / 4 * 4;
                    }
                }
            }
        }

        // Exports: the directory's tables, and each address and name.
        if let Some(d) = file.data_directory(directory::EXPORT)
            && d.virtual_address.get() != 0
        {
            let at = d.virtual_address.get();
            held(at, 1, 40)?;
            let (Some(functions), Some(names), Some(count), Some(named)) = (
                read32(at + 28),
                read32(at + 32),
                read32(at + 20),
                read32(at + 24),
            ) else {
                return Err(image_error(at, ImageProblem::DirectoryOutside));
            };
            for field in [12, 28, 32, 36] {
                if let Some(v) = read32(at + field) {
                    add(at + field, v, Relation::ImageRelative)?;
                }
            }
            held(functions, u64::from(count), 4)?;
            held(names, u64::from(named), 4)?;
            for i in 0..count {
                if let Some(v) = read32(functions + 4 * i) {
                    add(functions + 4 * i, v, Relation::ImageRelative)?;
                }
            }
            for i in 0..named {
                if let Some(v) = read32(names + 4 * i) {
                    add(names + 4 * i, v, Relation::ImageRelative)?;
                }
            }
        }

        // Resources: each data entry's RVA.
        if let Some(d) = file.data_directory(directory::RESOURCE)
            && d.virtual_address.get() != 0
        {
            let root = d.virtual_address.get();
            let outside = || image_error(root, ImageProblem::DirectoryOutside);
            // Each directory once, and no more entries in all than the
            // directory's bytes hold: a tree, as linkers write it, never
            // more (a cycle, or directories sharing entries, would be).
            let mut budget = d.size.get().min(len32(file.data().len())) / 8;
            let mut seen = alloc::collections::BTreeSet::new();
            let mut directories = vec![(root, 0u32)];
            while let Some((dir, depth)) = directories.pop() {
                if depth > 8 || !seen.insert(dir) {
                    continue;
                }
                let counts =
                    read32(dir.checked_add(12).ok_or_else(outside)?).ok_or_else(outside)?;
                let entries = (counts & 0xFFFF) + (counts >> 16);
                budget = budget.checked_sub(entries).ok_or_else(outside)?;
                let table = held(
                    dir.checked_add(16).ok_or_else(outside)?,
                    u64::from(entries),
                    8,
                )?;
                for entry in table.as_chunks::<8>().0 {
                    let offset = u32::from_le_bytes([entry[4], entry[5], entry[6], entry[7]]);
                    let at = root.checked_add(offset & 0x7FFF_FFFF).ok_or_else(outside)?;
                    if offset & 0x8000_0000 != 0 {
                        directories.push((at, depth + 1));
                    } else if let Some(v) = read32(at) {
                        add(at, v, Relation::ImageRelative)?;
                    }
                }
            }
        }

        // The guard tables' entries.
        if let Some(config) = file.load_config() {
            let stride = 4 + u32::try_from(config.guard_table_stride()).unwrap_or(0);
            for (table, count, _) in GUARD_TABLES {
                let (Some(va), Some(n)) = (config.get(table), config.get(count)) else {
                    continue;
                };
                if va == 0 {
                    continue;
                }
                let Some(start) = va
                    .checked_sub(self.base)
                    .and_then(|r| u32::try_from(r).ok())
                else {
                    continue;
                };
                held(start, n, stride)?;
                for i in 0..u32::try_from(n).unwrap_or(0) {
                    let site = start + i * stride;
                    if let Some(v) = read32(site) {
                        add(site, v, Relation::ImageRelative)?;
                    }
                }
            }
        }
        references.extend(sizes);
        Ok(())
    }

    /// The module.
    #[allow(clippy::too_many_lines)]
    fn raise(
        self,
        image: model::Image<'data>,
        file: &ImageFile<'data>,
        debug: &Debug<'data>,
        references: Vec<Found>,
        map: &'static RelocationMap,
        isa: AnyIsa,
    ) -> Result<Module<'data>, RaiseError> {
        let n = self.pieces.len();
        let sorts = self.sorted_tables(&image, file);
        let mut targets = Targets {
            layout: &self,
            sorts: &sorts,
            symbols: Vec::new(),
            placed: Vec::new(),
            anchors: vec![vec![0]; n],
            by_place: BTreeMap::new(),
        };

        // The image's base, then the PDB's symbols, where they are.
        targets.symbols.push(Symbol {
            name: Cow::Borrowed(b"__ImageBase"),
            binding: Binding::Global,
            definition: Definition::Format,
            format: crate::module::SymbolFormat::Pe(SymbolFormat {
                kind: SymbolKind::ImageBase,
                rva: 0,
            }),
        });
        targets.placed.push(None);
        let mut seen = alloc::collections::BTreeSet::new();
        for s in &debug.symbols {
            let class = match s.kind {
                DebugSymbolKind::Public { .. } => 0u8,
                DebugSymbolKind::Procedure { .. } => 1,
                DebugSymbolKind::Data { .. } => 2,
            };
            if !seen.insert((s.section, s.offset, class, s.name.clone())) {
                continue;
            }
            let rva = match s.section {
                0 => None,
                k => self
                    .outputs
                    .get(usize::from(k) - 1)
                    .map(|o| o.rva.wrapping_add(s.offset)),
            };
            let place = rva.and_then(|rva| self.place(rva));
            let binding = match s.kind {
                DebugSymbolKind::Public { .. } => Binding::Global,
                DebugSymbolKind::Procedure { global } | DebugSymbolKind::Data { global, .. } => {
                    if global {
                        Binding::Global
                    } else {
                        Binding::Local
                    }
                }
            };
            targets.add(
                Symbol {
                    name: s.name.clone(),
                    binding,
                    definition: if s.section == 0 {
                        Definition::Absolute(u64::from(s.offset))
                    } else {
                        Definition::Format
                    },
                    format: crate::module::SymbolFormat::Pe(SymbolFormat {
                        kind: SymbolKind::Debug(s.kind),
                        rva: rva.unwrap_or(s.offset),
                    }),
                },
                place,
            );
        }

        // Each reference, in its piece, naming its target's symbol.
        let mut per_piece: Vec<Vec<(Found, SymbolId, Option<SymbolId>)>> = vec![Vec::new(); n];
        for mut r in references {
            let symbol = if r.end {
                // A range's end: where the next piece in its section
                // starts, if one starts there (the padding before it is
                // the range's); else its last piece's start, plus.
                let (k, offset) = self
                    .end_place(r.target)
                    .ok_or_else(|| image_error(r.target, ImageProblem::TargetOutside))?;
                match self.pieces.get(k + 1) {
                    Some(next) if next.rva == r.target && next.output == self.pieces[k].output => {
                        targets.symbol(r.target, 0)?
                    }
                    _ => {
                        r.addend = i64::from(offset);
                        targets.symbol(self.pieces[k].rva, 0)?
                    }
                }
            } else {
                targets.symbol(r.target, r.flags)?
            };
            let from = r.from.map(|from| targets.symbol(from, 0)).transpose()?;
            let k = self
                .piece_holding(r.site)
                .filter(|&k| r.site + r.width <= self.pieces[k].end())
                .ok_or_else(|| image_error(r.site, ImageProblem::SiteOutside))?;
            if sorts[k].is_some() && absolute(&r) {
                return Err(image_error(r.site, ImageProblem::TargetInSortedTable));
            }
            per_piece[k].push((r, symbol, from));
        }

        // The entry point and the directories, as references to targets.
        let entry = match image.headers.address_of_entry_point {
            0 => None,
            rva => Some(position(targets.symbol(rva, 0)?, 0)),
        };
        let first_section = self.outputs.first().map_or(u32::MAX, |o| o.rva);
        let mut directories = Vec::with_capacity(image.directories.len());
        for (index, d) in image.directories.iter().enumerate() {
            let format = if index == directory::SECURITY && d.address != 0 {
                DirectoryFormat::Certificate(*d)
            } else if index == directory::BASERELOC && d.address != 0 {
                DirectoryFormat::BaseRelocations
            } else if d.address == 0 || d.address < first_section {
                DirectoryFormat::Kept(*d)
            } else {
                let start = targets.symbol(d.address, 0)?;
                let (k, offset) = d
                    .address
                    .checked_add(d.size)
                    .filter(|_| d.size != 0)
                    .and_then(|end| self.end_place(end))
                    .ok_or_else(|| image_error(d.address, ImageProblem::DirectoryOutside))?;
                // (The end: its piece's start, plus.)
                let piece = targets.symbol(self.pieces[k].rva, 0)?;
                DirectoryFormat::Range {
                    start: position(start, 0),
                    end: position(piece, i64::from(offset)),
                }
            };
            directories.push(format);
        }

        // Labels: each piece's anchors, sorted; a code piece takes a range
        // of labels as long as it is (its own labels are at its offsets).
        let Targets {
            mut symbols,
            placed,
            mut anchors,
            ..
        } = targets;
        for a in &mut anchors {
            a.sort_unstable();
            a.dedup();
        }
        let mut first_labels = Vec::with_capacity(n);
        let mut next = 0u32;
        for (k, p) in self.pieces.iter().enumerate() {
            first_labels.push(next);
            let span = if self.is_code(p) {
                p.size.saturating_add(1)
            } else {
                u32::try_from(anchors[k].len()).unwrap_or(u32::MAX)
            };
            next = next.saturating_add(span);
        }

        // Each piece raised, in parallel.
        let indexes: Vec<usize> = (0..n).collect();
        let raised = turbonop_par::map_balanced(&indexes, 16, |&k| {
            self.raise_piece(k, &per_piece[k], &anchors[k], first_labels[k], map, &isa)
        });
        let mut sections = Vec::with_capacity(n);
        let mut anchor_labels = Vec::with_capacity(n);
        for (k, r) in raised.into_iter().enumerate() {
            let (contents, labels, kinds) = r?;
            let p = &self.pieces[k];
            let o = &image.sections[usize::from(p.output)];
            let output_name: &[u8] = &o.name[..o.name.iter().position(|&b| b == 0).unwrap_or(8)];
            let group = self.group_at(p.rva);
            let name = group.unwrap_or(output_name);
            let kind = section_kind(&contents, name, p, sorts[k]);
            sections.push(Section {
                name: Cow::Owned(name.to_vec()),
                kind,
                alignment: p.alignment,
                flags: u64::from(p.characteristics),
                contents,
                format: crate::module::SectionFormat::Pe(PieceFormat {
                    output: p.output,
                    rva: p.rva,
                    size: p.size,
                    module: p.module,
                    group: group.map(|g| Cow::Owned(g.to_vec())),
                    sort: sorts[k],
                    kinds,
                }),
            });
            anchor_labels.push(labels);
        }

        // Symbols bound to their labels.
        for (s, place) in symbols.iter_mut().zip(&placed) {
            if let Some((k, offset)) = *place
                && let Ok(i) = anchors[k].binary_search(&offset)
            {
                s.definition = Definition::Label {
                    section: SectionId(u32::try_from(k).unwrap_or(u32::MAX)),
                    label: anchor_labels[k][i],
                };
            }
        }

        let outputs = self
            .outputs
            .iter()
            .map(|o| OutputSection {
                fill: o.fill,
                contents: o.contents,
            })
            .collect();
        Ok(Module {
            isa: Some(isa),
            sections,
            symbols,
            groups: Vec::new(),
            labels: next,
            format: FormatData::Pe(ImageFormat {
                image,
                outputs,
                entry,
                directories,
                modules: debug.modules.clone(),
                relocatable: self.relocatable,
            }),
        })
    }

    /// Whether piece `k` is code.
    fn is_code(&self, p: &Piece) -> bool {
        p.module.is_some()
            && p.characteristics & (scn::CNT_CODE | scn::MEM_EXECUTE) != 0
            && self.outputs[usize::from(p.output)].characteristics & scn::MEM_EXECUTE != 0
    }

    /// Which pieces are sorted tables: `.pdata` (the exception
    /// directory, all of a piece no contribution covers), and each guard
    /// table that fills a piece.
    fn sorted_tables(&self, image: &model::Image<'_>, file: &ImageFile<'_>) -> Vec<Option<Sort>> {
        let mut sorts = vec![None; self.pieces.len()];
        let mut mark = |rva: u32, size: u32, stride: u32, table: SortedTable, contributed: bool| {
            if rva == 0 || size == 0 || stride < 4 || !size.is_multiple_of(stride) {
                return;
            }
            // The piece is the table, but for padding to 4 bytes after
            // entries of 5.
            if let Some(k) = self.piece_holding(rva)
                && self.pieces[k].rva == rva
                && (size..size.saturating_add(4)).contains(&self.pieces[k].size)
                && (contributed || self.pieces[k].module.is_none())
            {
                sorts[k] = Some(Sort { stride, table });
            }
        };
        let exception = image
            .directories
            .get(directory::EXCEPTION)
            .copied()
            .unwrap_or_default();
        mark(
            exception.address,
            exception.size,
            12,
            SortedTable::RuntimeFunctions,
            false,
        );
        if let Some(config) = file.load_config() {
            let stride = 4 + u32::try_from(config.guard_table_stride()).unwrap_or(0);
            for (table, count, which) in GUARD_TABLES {
                let (Some(va), Some(n)) = (config.get(table), config.get(count)) else {
                    continue;
                };
                let rva = va
                    .checked_sub(self.base)
                    .and_then(|r| u32::try_from(r).ok())
                    .unwrap_or(0);
                let size = u32::try_from(n)
                    .ok()
                    .and_then(|n| n.checked_mul(stride))
                    .unwrap_or(0);
                if va != 0 {
                    mark(rva, size, stride, which, true);
                }
            }
        }
        sorts
    }

    /// The grouped section's name at `rva`, if the POGO entry gives one.
    fn group_at(&self, rva: u32) -> Option<&'data [u8]> {
        self.groups
            .iter()
            .find(|g| g.0 <= rva && rva < g.0 + g.1)
            .map(|g| g.2)
    }

    /// Piece `k` raised: its contents, its anchors' labels, and the types
    /// the map wouldn't choose.
    fn raise_piece(
        &self,
        k: usize,
        references: &[(Found, SymbolId, Option<SymbolId>)],
        anchors: &[u32],
        first_label: u32,
        map: &'static RelocationMap,
        isa: &AnyIsa,
    ) -> Result<(Contents, Vec<Label>, Vec<KindChoice>), RaiseError> {
        let p = &self.pieces[k];
        let held = self.held(p);
        let numbered = |from: u32| -> Vec<Label> {
            (0..len32(anchors.len())).map(|i| Label(from + i)).collect()
        };
        // Zero-fill: bytes the file doesn't hold, and uninitialized data
        // (`.bss`) that the file holds as zeros before initialized data.
        let o = &self.outputs[usize::from(p.output)];
        let zero = p.characteristics & scn::CNT_UNINITIALIZED_DATA != 0
            && references.is_empty()
            && held.iter().all(|&b| b == 0);
        if zero || len32(o.bytes.len()) <= p.rva - o.rva {
            let labels = numbered(first_label);
            return Ok((
                Contents::Uninitialized(Uninitialized {
                    size: u64::from(p.size),
                    labels: labels
                        .iter()
                        .zip(anchors)
                        .map(|(&l, &o)| (l, u64::from(o)))
                        .collect(),
                }),
                labels,
                Vec::new(),
            ));
        }
        // The bytes, as an object's would be: each field holding its
        // addend.
        // (A header may declare a section gigabytes long that the file
        // holds a page of: what is made of it is bounded by the file.)
        if p.size as usize - held.len() > self.file_size {
            return Err(image_error(
                p.rva + len32(held.len()),
                ImageProblem::PartlyHeld,
            ));
        }
        let mut bytes = vec![0u8; p.size as usize];
        bytes[..held.len()].copy_from_slice(held);
        let mut located = Vec::with_capacity(references.len());
        let mut tables = Vec::new();
        for &(r, symbol, from) in references {
            let offset = r.site - p.rva;
            match r.mapping {
                Some(mapping) => {
                    if !mapping
                        .addend
                        .write(&mut bytes[offset as usize..], r.addend)
                    {
                        return Err(image_error(r.site, ImageProblem::Addend));
                    }
                    located.push(Located {
                        offset,
                        symbol,
                        kind: r.kind,
                        mapping,
                        addend: r.addend,
                    });
                }
                None => tables.push((offset, r, symbol, from)),
            }
        }
        if self.is_code(p) && tables.is_empty() {
            let section = SectionId(u32::try_from(k).unwrap_or(u32::MAX));
            if let Some(raised) = code::raise(
                isa,
                &CodeSection {
                    section,
                    bytes: &bytes,
                    relocations: &located,
                    anchors,
                    first_label,
                    map,
                },
            ) {
                if let Some(&at) = raised.outside.first() {
                    return Err(image_error(p.rva + at, ImageProblem::PcRelativeUnaccounted));
                }
                return Ok((Contents::Code(raised.code), raised.anchors, raised.choices));
            }
        }
        // Data: each field zeroed, its reference holding the addend.
        let labels = numbered(first_label);
        let mut data = Data {
            bytes,
            references: Vec::with_capacity(references.len()),
            labels: labels
                .iter()
                .copied()
                .zip(anchors.iter().copied())
                .collect(),
        };
        let mut choices = Vec::new();
        for r in &located {
            let m = r.mapping;
            let field = m.data_field();
            m.addend.write(&mut data.bytes[r.offset as usize..], 0);
            if map.kind(field, m.relation, m.part).map(|d| d.kind) != Some(r.kind) {
                choices.push(KindChoice {
                    label: None,
                    offset: r.offset,
                    kind: r.kind,
                });
            }
            data.references.push(DataReference {
                offset: r.offset,
                field,
                reference: Reference {
                    referent: Referent::Symbol(r.symbol),
                    addend: r.addend.wrapping_add(bias(field, m)),
                    relation: m.relation,
                    part: m.part,
                    certainty: Certainty::Certain,
                },
            });
        }
        for &(offset, r, symbol, from) in &tables {
            data.bytes[offset as usize..offset as usize + 4].fill(0);
            let relation = match (r.relation, from) {
                (Relation::Difference(_), Some(from)) => {
                    Relation::Difference(Referent::Symbol(from))
                }
                (relation, _) => relation,
            };
            data.references.push(DataReference {
                offset,
                field: DataField::Width(4),
                reference: Reference {
                    referent: Referent::Symbol(symbol),
                    addend: r.addend,
                    relation,
                    part: Part::Whole,
                    certainty: Certainty::Certain,
                },
            });
        }
        data.references.sort_by_key(|r| r.offset);
        Ok((Contents::Data(data), labels, choices))
    }
}

/// The symbols, and where each is: the PDB's, and a nameless one for
/// each target no symbol of the PDB is at.
struct Targets<'l, 'data> {
    layout: &'l Layout<'data>,
    sorts: &'l [Option<Sort>],
    symbols: Vec<Symbol<'data>>,
    /// Each symbol's piece and offset, if it is in one.
    placed: Vec<Option<(usize, u32)>>,
    /// Each piece's anchors: offsets where labels go.
    anchors: Vec<Vec<u32>>,
    /// The first symbol at each place.
    by_place: BTreeMap<(usize, u32), u32>,
}

impl<'data> Targets<'_, 'data> {
    /// Adds `symbol`, at `place`.
    fn add(&mut self, symbol: Symbol<'data>, place: Option<(usize, u32)>) -> SymbolId {
        let id = u32::try_from(self.symbols.len()).unwrap_or(u32::MAX);
        self.symbols.push(symbol);
        self.placed.push(place);
        if let Some(p) = place {
            self.anchors[p.0].push(p.1);
            self.by_place.entry(p).or_insert(id);
        }
        SymbolId(id)
    }

    /// The symbol a reference to `rva` names: the first at its place, or
    /// a new nameless one; the image's base at RVA 0.
    fn symbol(&mut self, rva: u32, flags: u16) -> Result<SymbolId, RaiseError> {
        let place = self.layout.place(rva);
        self.symbol_at(place, rva, flags)
    }

    /// The symbol a reference to `rva` names, at `place`.
    fn symbol_at(
        &mut self,
        place: Option<(usize, u32)>,
        rva: u32,
        flags: u16,
    ) -> Result<SymbolId, RaiseError> {
        let Some(place) = place else {
            if rva == 0 {
                return Ok(SymbolId(0));
            }
            return Err(image_error(rva, ImageProblem::TargetOutside));
        };
        if place.1 != 0 && self.sorts[place.0].is_some() {
            return Err(image_error(rva, ImageProblem::TargetInSortedTable));
        }
        if let Some(&id) = self.by_place.get(&place) {
            return Ok(SymbolId(id));
        }
        Ok(self.add(
            Symbol {
                name: Cow::Borrowed(b""),
                binding: Binding::Local,
                definition: Definition::Format,
                format: crate::module::SymbolFormat::Pe(SymbolFormat {
                    kind: SymbolKind::Target { flags },
                    rva,
                }),
            },
            Some(place),
        ))
    }
}

/// The guard tables: each one's pointer and count in the load config.
const GUARD_TABLES: [(Field, Field, SortedTable); 4] = [
    (
        field::GUARD_CF_FUNCTION_TABLE,
        field::GUARD_CF_FUNCTION_COUNT,
        SortedTable::GuardFunctions,
    ),
    (
        field::GUARD_ADDRESS_TAKEN_IAT_ENTRY_TABLE,
        field::GUARD_ADDRESS_TAKEN_IAT_ENTRY_COUNT,
        SortedTable::GuardAddressTakenImports,
    ),
    (
        field::GUARD_LONG_JUMP_TARGET_TABLE,
        field::GUARD_LONG_JUMP_TARGET_COUNT,
        SortedTable::GuardLongJumpTargets,
    ),
    (
        field::GUARD_EH_CONTINUATION_TABLE,
        field::GUARD_EH_CONTINUATION_COUNT,
        SortedTable::GuardEhContinuations,
    ),
];

/// A reference to `symbol`'s place, plus `addend`, as an RVA.
fn position(symbol: SymbolId, addend: i64) -> Reference {
    Reference::new(Referent::Symbol(symbol), addend, Relation::ImageRelative)
}

/// Whether `r` is an absolute address (a base relocation's kind).
fn absolute(r: &Found) -> bool {
    r.relation == Relation::Address && r.mapping.is_some_and(|m| m.after.is_none())
}

/// What a piece holds.
fn section_kind(contents: &Contents, name: &[u8], p: &Piece, sort: Option<Sort>) -> SectionKind {
    match contents {
        Contents::Code(_) => SectionKind::Code,
        Contents::Uninitialized(_) => SectionKind::Uninitialized,
        Contents::Data(_) => {
            if sort.is_some_and(|s| s.table == SortedTable::RuntimeFunctions)
                || name.starts_with(b".pdata")
                || name.starts_with(b".xdata")
            {
                SectionKind::Unwind
            } else if p.characteristics & (scn::CNT_CODE | scn::MEM_EXECUTE) != 0 {
                SectionKind::Code
            } else if p.characteristics & scn::MEM_WRITE != 0 {
                SectionKind::Data
            } else {
                SectionKind::ReadOnly
            }
        }
    }
}

//! A PE image raised into a module, from its PDB's contributions,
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
use turbonop_pe_image::relocation::{DynamicTable, base_relocation_type};
use turbonop_pe_image::{ImageFile, directory, model, resources};

use super::debug::{Debug, DebugSymbolKind};
use super::thunks::{self, Rooms};
use super::value::{PAGE, Places, field_value, in_width};
use super::{
    DirectoryFormat, ImageFormat, OutputContents, OutputSection, PieceFormat, Sort, SortedTable,
    SymbolFormat, SymbolKind,
};
use crate::code::{self, CodeSection, KindChoice, Located, bias};
use crate::error::{ImageProblem, RaiseError, Unsupported};
use crate::module::{
    Binding, Contents, Definition, FormatData, Module, Section, SectionKind, Symbol, Uninitialized,
};
use crate::relocation::{self, Addend, Mapping, RelocationMap};

/// The image `data`, with what its PDB says (`debug`), as a module: tier A
/// of docs/raising-images.md.
///
/// # Errors
///
/// [`RaiseError`]: the image doesn't read; it is one this doesn't raise
/// ([`Unsupported`]: not x64, ARM64, or x86, no FIXUP stream, `/clr`, hybrid, dynamic
/// relocations, XFG); or a check fails, at an RVA ([`ImageProblem`]): a
/// base relocation with no absolute reference, a site that doesn't hold
/// its target plus an addend in the image, a PC-relative operand leaving
/// its piece with no reference, a table disagreeing with FIXUP, or
/// contributions, sites, or targets where no piece is.
pub fn raise<'data>(data: &'data [u8], debug: &Debug<'data>) -> Result<Module<'data>, RaiseError> {
    let fixups = debug
        .fixups
        .as_ref()
        .ok_or(RaiseError::Unsupported(Unsupported::NoFixups))?;
    raise_with(data, debug, fixups, &Hints::default())
}

/// What tiers B and C tell the raise beyond their records
/// (docs/raising-images.md): which records were inferred, the spans of
/// code pieces known to be data, and whether a code piece that doesn't
/// raise as code (a PC-relative operand nothing accounts for) is kept as
/// data rather than refused.
#[derive(Clone, Copy, Debug, Default)]
pub(super) struct Hints<'h> {
    /// The sites of the records that were inferred, sorted.
    pub inferred: &'h [u32],
    /// Spans (RVAs, sorted, apart) of code pieces that are data: switch
    /// tables, their index tables.
    pub data: &'h [(u32, u32)],
    /// Keep a code piece that doesn't raise as code as data.
    pub lenient: bool,
    /// The RVAs (sorted) of code pieces to keep as data whatever they
    /// hold: pieces layer 3 couldn't raise to functions.
    pub as_data: &'h [u32],
}

/// The image `data` raised from `fixups` (the FIXUP stream's, or records
/// inferred in their form) and what else `debug` gives.
pub(super) fn raise_with<'data>(
    data: &'data [u8],
    debug: &Debug<'data>,
    fixups: &[Fixup],
    hints: &Hints<'_>,
) -> Result<Module<'data>, RaiseError> {
    let (layout, references, image, file, map, isa) = prepare(data, debug, fixups, hints)?;
    layout.raise(image, &file, debug, references, map, isa, hints)
}

/// The references an image's raise finds (its records' and the tables'),
/// before any module is made: what tiers B and C are scored on.
pub(super) fn references_with<'data>(
    data: &'data [u8],
    debug: &Debug<'data>,
    fixups: &[Fixup],
    hints: &Hints<'_>,
) -> Result<Vec<super::ImageReference>, RaiseError> {
    let (_, references, ..) = prepare(data, debug, fixups, hints)?;
    Ok(references
        .iter()
        .map(|r| super::ImageReference {
            site: r.site,
            width: r.width,
            target: r.target,
            addend: r.addend,
            kind: r.kind,
            relation: r.relation,
            certainty: r.certainty,
            table: r.mapping.is_none(),
        })
        .collect())
}

/// What [`prepare`] gives.
type Prepared<'data> = (
    Layout<'data>,
    Vec<Found>,
    model::Image<'data>,
    ImageFile<'data>,
    &'static RelocationMap,
    AnyIsa,
);

/// The references the image's raise finds from its PDB's FIXUP stream and
/// the tables the format defines (tier A), checked as the raise checks
/// them, before any module is made: tiers B and C are scored on these.
///
/// # Errors
///
/// As [`raise`].
pub fn references<'data>(
    data: &'data [u8],
    debug: &Debug<'data>,
) -> Result<Vec<super::ImageReference>, RaiseError> {
    let fixups = debug
        .fixups
        .as_ref()
        .ok_or(RaiseError::Unsupported(Unsupported::NoFixups))?;
    references_with(data, debug, fixups, &Hints::default())
}

/// The image's layout and its references, checked.
fn prepare<'data>(
    data: &'data [u8],
    debug: &Debug<'data>,
    fixups: &[Fixup],
    hints: &Hints<'_>,
) -> Result<Prepared<'data>, RaiseError> {
    let file = ImageFile::parse(data)?;
    let image = model::Image::parse(data)?;
    let machine = Machine(image.headers.machine);
    if !raised(machine) {
        return Err(RaiseError::Unsupported(Unsupported::Machine(machine)));
    }
    if debug.machine != 0 && debug.machine != machine.0 {
        return Err(RaiseError::Unsupported(Unsupported::DebugMachine(Machine(
            debug.machine,
        ))));
    }
    refuse(&file, &image)?;
    let map = relocation::coff(machine).ok_or(RaiseError::Machine(machine))?;
    let isa =
        AnyIsa::new(machine.arch(), &Config::default()).ok_or(RaiseError::Machine(machine))?;

    let layout = Layout::new(&image, &file, debug, Some(fixups))?;
    let mut references = layout.fixups(fixups, map, machine, hints.lenient)?;
    for r in &mut references {
        if hints.inferred.binary_search(&r.site).is_ok() {
            r.certainty = Certainty::Inferred;
        }
    }
    layout.check_base_relocations(&file, &references)?;
    layout.tables(&file, &mut references)?;
    references.sort_by_key(|r| r.site);
    if hints.lenient {
        // (An inferred reference whose field overlaps a table's gives way:
        // the table's format says what its field is.)
        let mut kept: Vec<Found> = Vec::with_capacity(references.len());
        for r in references {
            match kept.last() {
                Some(last) if r.site < last.site + last.width => {
                    if last.certainty == Certainty::Inferred && r.certainty != Certainty::Inferred {
                        kept.pop();
                        kept.push(r);
                    } else if r.certainty != Certainty::Inferred {
                        return Err(image_error(r.site, ImageProblem::FieldsOverlap));
                    }
                }
                _ => kept.push(r),
            }
        }
        references = kept;
    }
    for pair in references.windows(2) {
        if pair[1].site < pair[0].site + pair[0].width {
            return Err(image_error(pair[1].site, ImageProblem::FieldsOverlap));
        }
    }
    Ok((layout, references, image, file, map, isa))
}

/// Whether images of `machine` are raised: x64, ARM64, and x86.
pub(super) fn raised(machine: Machine) -> bool {
    matches!(machine, Machine::AMD64 | Machine::ARM64 | Machine::I386)
}

/// Refuses images this doesn't raise.
pub(super) fn refuse(file: &ImageFile<'_>, image: &model::Image<'_>) -> Result<(), RaiseError> {
    let directory = |index: usize| image.directories.get(index).copied().unwrap_or_default();
    if directory(directory::COM_DESCRIPTOR).address != 0 {
        return Err(RaiseError::Unsupported(Unsupported::Clr));
    }
    if let Some(config) = file.load_config() {
        let set = |f| config.get(f).is_some_and(|v| v != 0);
        if set(field::CHPE_METADATA_POINTER) {
            return Err(RaiseError::Unsupported(Unsupported::Hybrid));
        }
        // (WIP, 8.6.7: the table is read whole, but lowering doesn't make
        // it again yet, so an image with one is still refused.)
        if dynamic_table(file)?.is_some() {
            return Err(RaiseError::Unsupported(Unsupported::DynamicRelocations));
        }
        if config.guard_flags() & guard_flags::XFG_ENABLED != 0 {
            return Err(RaiseError::Unsupported(Unsupported::Xfg));
        }
    }
    Ok(())
}

/// The image's dynamic value relocation table, read whole, if it has one:
/// refused unless it is one this lowers again (version 1, of relocation
/// blocks and function overrides, read back the same:
/// [`DynamicRelocationTable::read`](turbonop_pe_image::relocation::DynamicRelocationTable::read)),
/// named by its section and offset, right after the base relocations in
/// their section, as link.exe places it.
pub(super) fn dynamic_table(file: &ImageFile<'_>) -> Result<Option<DynamicTable<u32>>, RaiseError> {
    let Some(config) = file.load_config() else {
        return Ok(None);
    };
    let value = |f| config.get(f).unwrap_or(0);
    let (pointer, offset, section) = (
        value(field::DYNAMIC_VALUE_RELOC_TABLE),
        value(field::DYNAMIC_VALUE_RELOC_TABLE_OFFSET),
        value(field::DYNAMIC_VALUE_RELOC_TABLE_SECTION),
    );
    if pointer == 0 && offset == 0 && section == 0 {
        return Ok(None);
    }
    let refused = Err(RaiseError::Unsupported(Unsupported::DynamicRelocations));
    if pointer != 0 {
        return refused;
    }
    let (Some(table), Some(relocations)) = (
        config.dynamic_relocations(),
        file.data_directory(directory::BASERELOC),
    ) else {
        return refused;
    };
    let after = usize::try_from(section)
        .ok()
        .and_then(|k| k.checked_sub(1))
        .and_then(|k| file.sections().get(k))
        .is_some_and(|s| {
            s.virtual_address.get() == relocations.virtual_address.get()
                && u64::from(relocations.size.get()) == offset
        });
    match table.read() {
        Some(t) if after => Ok(Some(t)),
        _ => refused,
    }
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
pub(super) struct Output<'data> {
    pub(super) rva: u32,
    /// How far it extends in memory.
    pub(super) extent: u32,
    /// Its bytes in the file.
    pub(super) bytes: &'data [u8],
    pub(super) characteristics: u32,
    pub(super) fill: u8,
    pub(super) contents: OutputContents,
}

impl Output<'_> {
    /// Whether its bytes `from..to` are padding before a piece of
    /// `alignment`: the fill, as many as reach the alignment. (Bytes the
    /// file doesn't hold are zero.)
    fn padding(&self, from: u32, to: u32, alignment: u32) -> bool {
        align_up(self.rva + from, alignment) == self.rva + to && self.filled(from, to)
    }

    /// Whether its bytes `from..to` are all the fill. (Bytes the file
    /// doesn't hold are zero.)
    fn filled(&self, from: u32, to: u32) -> bool {
        let held = len32(self.bytes.len());
        (to <= held || self.fill == 0)
            && self.bytes[from.min(held) as usize..to.min(held) as usize]
                .iter()
                .all(|&b| b == self.fill)
    }
}

/// A piece: a contribution, or bytes none covers.
#[derive(Clone, Copy, Debug)]
pub(super) struct Piece {
    pub(super) output: u16,
    pub(super) rva: u32,
    pub(super) size: u32,
    pub(super) alignment: u32,
    pub(super) characteristics: u32,
    pub(super) module: Option<u16>,
}

impl Piece {
    /// Where it ends (at the top of the address space, for one that would
    /// run past it).
    pub(super) fn end(&self) -> u32 {
        self.rva.saturating_add(self.size)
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
    /// Whether it was inferred.
    certainty: Certainty,
}

/// The image's pieces, and where things are.
pub(super) struct Layout<'data> {
    pub(super) outputs: Vec<Output<'data>>,
    /// The pieces, by RVA.
    pub(super) pieces: Vec<Piece>,
    pub(super) base: u64,
    pub(super) size_of_image: u32,
    /// The file's length: no piece the file holds only part of is made
    /// whole (with zeros) past this many bytes more.
    file_size: usize,
    /// The base relocations' section, if the image has them.
    relocatable: bool,
    /// Whether no field a base relocation patches crosses a page, in an
    /// image that may move anywhere (`DYNAMIC_BASE`): as link.exe places
    /// pieces, moving each on until none of its does
    /// ([`ImageFormat::pages_uncrossed`]).
    pages_uncrossed: bool,
    /// The POGO entry's groups: (RVA, size, name).
    groups: Vec<(u32, u32, &'data [u8])>,
    /// The TLS template's start and end, if the image has a TLS
    /// directory.
    tls: Option<(u32, u32)>,
    /// ARM64's rooms for range-extension thunks, and the branches through
    /// thunks.
    pub(super) rooms: Rooms,
    /// The dynamic value relocation table, read whole, if the image has
    /// one ([`dynamic_table`]).
    #[allow(dead_code)] // (WIP, 8.6.7: lowering doesn't use it yet.)
    dynamic: Option<DynamicTable<u32>>,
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

    fn tls(&self) -> Option<(u32, u32)> {
        self.tls
    }
}

impl<'data> Layout<'data> {
    /// The image's output sections and pieces; ARM64's rooms for
    /// range-extension thunks found from `records`' branches (the FIXUP
    /// stream's, or inferred records), if given.
    pub(super) fn new(
        image: &model::Image<'data>,
        file: &ImageFile<'data>,
        debug: &Debug<'_>,
        records: Option<&[Fixup]>,
    ) -> Result<Self, RaiseError> {
        let relocations = image
            .directories
            .get(directory::BASERELOC)
            .copied()
            .unwrap_or_default();
        // (x64's and x86's code is padded with `int3`; ARM64's with zeros.)
        let code_fill = if Machine(image.headers.machine) == Machine::ARM64 {
            0
        } else {
            0xCC
        };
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
                    fill: if code { code_fill } else { 0 },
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

        for list in &mut contributions {
            list.sort_by_key(|c| c.0);
        }
        // The fields base relocations patch: (RVA, width), sorted.
        let sites = outputs
            .iter()
            .find(|o| o.contents == OutputContents::BaseRelocations)
            .map(|o| relocation_sites(&o.bytes[..o.bytes.len().min(relocations.size as usize)]))
            .unwrap_or_default();
        let pages_uncrossed = image.headers.dll_characteristics
            & turbonop_pe_image::dll_characteristics::DYNAMIC_BASE
            != 0
            && !sites.is_empty()
            && sites
                .iter()
                .all(|&(at, width)| at % PAGE_SIZE <= PAGE_SIZE - width);
        let rooms = Self::rooms(image, &outputs, &mut contributions, debug, records);
        let groups: Vec<(u32, u32, &[u8])> = file
            .debug_entries()
            .find_map(|e| e.pogo())
            .map(|p| p.groups().map(|g| (g.rva.get(), g.size, g.name)).collect())
            .unwrap_or_default();
        let group_alignments = Self::group_alignments(&outputs, &contributions, &groups);

        let mut pieces = Vec::new();
        for (k, (o, list)) in outputs.iter().zip(&mut contributions).enumerate() {
            if o.contents == OutputContents::BaseRelocations {
                continue;
            }
            let output = u16::try_from(k).unwrap_or(u16::MAX);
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
                // (A group's first piece: aligned as its most aligned.)
                if let Some(&group) = group_alignments.get(&rva)
                    && group > alignment
                    && rva % group == 0
                {
                    alignment = group;
                }
                if offset > cursor && !o.padding(cursor, offset, alignment) {
                    // (An empty section the PDB doesn't list, an
                    // object's `.text$mn` most often, aligned it further:
                    // the least alignment, up to 16, that the padding
                    // reaches.)
                    // (Or it was moved on so that no field a base
                    // relocation patches crosses a page.)
                    let moved_on = || {
                        let from = sites.partition_point(|s| s.0 < rva);
                        let places: Vec<(u32, u32)> = sites[from..]
                            .iter()
                            .take_while(|s| s.0 < rva + size)
                            .map(|&(at, width)| (at - rva, width))
                            .collect();
                        let start = align_up(cursor, alignment);
                        pages_uncrossed
                            && o.filled(cursor, offset)
                            && start < offset
                            && uncrossed(o.rva, start, alignment, &places) == offset
                    };
                    // (link.exe's rule first: a further alignment the
                    // padding happens to reach is only a guess.)
                    if !moved_on() {
                        match (1..=4)
                            .map(|k| 1u32 << k)
                            .find(|&a| a > alignment && o.padding(cursor, offset, a))
                        {
                            Some(further) => alignment = further,
                            None => gap(&mut pieces, cursor, offset),
                        }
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
                // (ARM64's room for thunks after it is no piece's.)
                cursor = offset + size + rooms.after(rva + size);
            }
            if cursor < o.extent {
                gap(&mut pieces, cursor, o.extent);
            }
        }

        Ok(Layout {
            outputs,
            pieces,
            base: image.headers.image_base,
            size_of_image: image.headers.size_of_image,
            file_size: file.data().len(),
            relocatable: relocations.address != 0,
            pages_uncrossed,
            groups,
            rooms,
            dynamic: dynamic_table(file)?,
            tls: file.tls().and_then(|t| {
                let rva = |va: turbonop_core::Va| {
                    va.get()
                        .checked_sub(image.headers.image_base)
                        .and_then(|r| u32::try_from(r).ok())
                };
                let (start, end) = (rva(t.start_of_raw_data)?, rva(t.end_of_raw_data)?);
                (t.start_of_raw_data.get() != 0 && start <= end).then_some((start, end))
            }),
        })
    }

    /// Each grouped section's first contribution's RVA, and the largest
    /// alignment of the group's contributions: link.exe and turbonop-link
    /// start a group so, and a layout that moves the group keeps it.
    fn group_alignments(
        outputs: &[Output<'data>],
        contributions: &[Vec<(u32, u32, u32, u16)>],
        groups: &[(u32, u32, &[u8])],
    ) -> BTreeMap<u32, u32> {
        let mut out = BTreeMap::new();
        for &(rva, size, _) in groups {
            let end = rva.saturating_add(size);
            let Some((o, list)) = outputs
                .iter()
                .zip(contributions)
                .find(|(o, _)| o.rva <= rva && rva < o.rva.saturating_add(o.extent))
            else {
                continue;
            };
            let inside: Vec<&(u32, u32, u32, u16)> = list
                .iter()
                .filter(|c| (rva..end).contains(&(o.rva + c.0)))
                .collect();
            let (Some(first), Some(largest)) = (
                inside.first(),
                inside
                    .iter()
                    .map(|c| scn::alignment(c.2).unwrap_or(1))
                    .max(),
            ) else {
                continue;
            };
            out.insert(o.rva + first.0, largest);
        }
        out
    }

    /// ARM64's rooms for range-extension thunks after its pieces of code
    /// ([`Rooms::find`]), where the image's code is enough for its linker
    /// to have left them (32 KB). A contribution inside a room (link.exe's
    /// `* Linker *`) is taken out: the room is made again at lowering.
    fn rooms(
        image: &model::Image<'_>,
        outputs: &[Output<'data>],
        contributions: &mut [Vec<(u32, u32, u32, u16)>],
        debug: &Debug<'_>,
        records: Option<&[Fixup]>,
    ) -> Rooms {
        let Some(fixups) = records else {
            return Rooms::default();
        };
        let executable = |o: &Output<'_>| o.characteristics & scn::CNT_CODE != 0;
        let code: u32 = outputs
            .iter()
            .filter(|o| executable(o))
            .map(|o| o.extent)
            .sum();
        if Machine(image.headers.machine) != Machine::ARM64 || code < thunks::ROOMS_FROM {
            return Rooms::default();
        }
        let linker = |module: u16| {
            debug
                .modules
                .get(usize::from(module))
                .is_some_and(|n| &n[..] == b"* Linker *")
        };
        let mut pieces = Vec::new();
        for (o, list) in outputs.iter().zip(contributions.iter()) {
            if !executable(o) {
                continue;
            }
            // Each piece's room ends at most where the next piece not the
            // linker's starts (the linker's may be the room). (The
            // linker's own code, such as delay-load thunks, may have a
            // room too; its rooms hold no branches.)
            let own: Vec<u32> = list.iter().filter(|c| !linker(c.3)).map(|c| c.0).collect();
            for c in list.iter().filter(|c| c.1 != 0) {
                let next = own.partition_point(|&start| start <= c.0);
                let limit = own.get(next).copied().unwrap_or(o.extent);
                pieces.push(thunks::CodePiece {
                    rva: o.rva + c.0,
                    size: c.1,
                    limit: o.rva + limit,
                });
            }
        }
        let read = |rva: u32, len: u32| -> Option<&[u8]> {
            let o = outputs
                .iter()
                .find(|o| o.rva <= rva && rva < o.rva + o.extent)?;
            let at = (rva - o.rva) as usize;
            o.bytes.get(at..at.checked_add(len as usize)?)
        };
        let rooms = Rooms::find(&pieces, fixups, &read);
        if !rooms.spans.is_empty() {
            for (o, list) in outputs.iter().zip(contributions.iter_mut()) {
                list.retain(|c| !(linker(c.3) && c.1 != 0 && rooms.holds(o.rva + c.0)));
            }
        }
        rooms
    }

    /// The piece holding `rva`, by index.
    pub(super) fn piece_holding(&self, rva: u32) -> Option<usize> {
        let k = self
            .pieces
            .partition_point(|p| p.rva <= rva)
            .checked_sub(1)?;
        (rva < self.pieces[k].end()).then_some(k)
    }

    /// Where `rva` is, as a target: the piece holding it, or the piece it
    /// ends; and its offset there.
    pub(super) fn place(&self, rva: u32) -> Option<(usize, u32)> {
        if let Some(k) = self.piece_holding(rva) {
            return Some((k, rva - self.pieces[k].rva));
        }
        let k = self.pieces.partition_point(|p| p.end() < rva);
        let p = self.pieces.get(k)?;
        (p.end() == rva).then_some((k, p.size))
    }

    /// Where a table's field that names `rva` names it from, when no
    /// symbol can be there: inside a table lowering sorts (`table`: only a
    /// table's field, such as a POGO group's bounds), or in no piece (in
    /// padding, or past every piece of its section: [`beyond`](Self::beyond);
    /// or, a table's field, past the image: [`past`](Self::past)).
    /// The piece, and how far past its start.
    fn rebased(&self, rva: u32, sorts: &[Option<Sort>], table: bool) -> Option<(usize, u32)> {
        match self.place(rva) {
            Some((k, offset)) if offset != 0 && sorts[k].is_some() && table => Some((k, offset)),
            Some(_) => None,
            None if rva != 0 => self
                .beyond(rva)
                .or_else(|| self.past(rva).filter(|_| table)),
            None => None,
        }
    }

    /// Where `rva`, past the image, is from the image's last piece: that
    /// piece, and how far past its start. (A POGO group a tool that took
    /// sections out of the image left naming them: a resource-only
    /// language image's `.rsrc$02`.)
    fn past(&self, rva: u32) -> Option<(usize, u32)> {
        let k = self.pieces.len().checked_sub(1)?;
        let start = self.pieces[k].rva;
        (rva >= self.size_of_image && rva >= start).then(|| (k, rva - start))
    }

    /// Where `rva`, in no piece, is from the last piece before it in its
    /// output section, if the section's pages hold it (past what its
    /// header says it holds): that piece, and how far past its start.
    fn beyond(&self, rva: u32) -> Option<(usize, u32)> {
        let k = self
            .pieces
            .partition_point(|p| p.rva <= rva)
            .checked_sub(1)?;
        let p = &self.pieces[k];
        let o = usize::from(p.output);
        let end = self
            .outputs
            .get(o + 1)
            .map_or(self.size_of_image, |next| next.rva);
        (rva < end).then_some((k, rva - p.rva))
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
        let o = usize::from(p.output);
        let section = &self.outputs[o];
        // (Or past what its header says it holds, in its pages: a POGO
        // group's end some images put there.)
        let end = (section.rva + section.extent).max(
            self.outputs
                .get(o + 1)
                .map_or(self.size_of_image, |next| next.rva),
        );
        (rva <= end).then_some((k, rva - p.rva))
    }

    /// The bytes of `piece` the file holds (fewer than its size where the
    /// rest is zero-fill).
    pub(super) fn held(&self, piece: &Piece) -> &'data [u8] {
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
        machine: Machine,
        lenient: bool,
    ) -> Result<Vec<Found>, RaiseError> {
        // (A thunk's records are dropped with its room; a branch through a
        // thunk goes to the thunk's target.)
        let mut sorted: Vec<Fixup> = fixups
            .iter()
            .filter(|f| !self.rooms.holds(f.site))
            .map(|f| match self.rooms.through.get(&f.site) {
                Some(&to) => Fixup { target: to, ..*f },
                None => *f,
            })
            .collect();
        sorted.sort_unstable_by_key(|f| (f.site, f.kind, f.target, f.flags));
        sorted.dedup();
        // Each record's field, read.
        let mut fields = Vec::with_capacity(sorted.len());
        for f in sorted {
            let mapping = map.mapping(f.kind).ok_or_else(|| {
                image_error(
                    f.site,
                    ImageProblem::FixupType {
                        machine,
                        kind: f.kind,
                    },
                )
            })?;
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
            let word = bytes
                .get(..4)
                .map_or(0, |b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]));
            fields.push(ReadField {
                fixup: f,
                mapping,
                piece: k,
                value,
                word,
            });
        }
        let parts = self.part_addends(&fields, machine)?;
        let mut out = Vec::with_capacity(fields.len());
        for (field, part) in fields.iter().zip(parts) {
            let (f, mapping) = (field.fixup, field.mapping);
            let width = mapping.addend.width();
            let addend = match part {
                Some(addend) => addend,
                // (Through a thunk: to the thunk's target, as the object's
                // branch was.)
                None if self.rooms.through.contains_key(&f.site) => 0,
                None => {
                    let expected =
                        field_value(mapping, f.target, 0, f.site, self).ok_or_else(|| {
                            image_error(
                                f.site,
                                ImageProblem::FixupType {
                                    machine,
                                    kind: f.kind,
                                },
                            )
                        })?;
                    let difference = field.value.wrapping_sub(expected);
                    match mapping.addend {
                        Addend::Little(_) => in_width(difference, width),
                        _ => difference,
                    }
                }
            };
            // The cross-check: what it points at is in the image. (Tiers
            // B and C name an absolute value outside it from the image's
            // base or a place its low half names: a far pointer, a value
            // a program offsets by a constant.)
            if mapping.relation != Relation::SectionIndex && !(lenient && is_absolute(mapping)) {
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
                certainty: Certainty::Certain,
            });
        }
        Ok(out)
    }

    /// The addends of the fields that hold part of what they point at
    /// (ARM64's `ADRP` and its 12-bit offset, and a section offset's high
    /// and low 12 bits), by `fields`' order; `None` for a field that holds
    /// it whole. A high part's addend is its pair's: the low part after it,
    /// in its piece, of the same target, whose base register is the
    /// register the high part sets; the two give the whole point. A low
    /// part alone gives its offset in the page, so its addend is taken as
    /// the least that does (0 to 4095). A high part with no pair takes the
    /// least addend of the low parts of its target that agrees with it,
    /// else the whole pages it is off its target.
    fn part_addends(
        &self,
        fields: &[ReadField],
        machine: Machine,
    ) -> Result<Vec<Option<i64>>, RaiseError> {
        let mut addends: Vec<Option<i64>> = vec![None; fields.len()];
        let value_of = |field: &ReadField, addend: i64| -> Result<i64, RaiseError> {
            let f = field.fixup;
            field_value(field.mapping, f.target, addend, f.site, self).ok_or_else(|| {
                image_error(
                    f.site,
                    ImageProblem::FixupType {
                        machine,
                        kind: f.kind,
                    },
                )
            })
        };
        // The low parts: their offsets in the page (or the low bits).
        let mut lows: BTreeMap<u32, Vec<i64>> = BTreeMap::new();
        for (i, field) in fields.iter().enumerate() {
            if part_of(field.mapping) == Some(PartKind::Low) {
                let addend = (field.value - value_of(field, 0)?).rem_euclid(PAGE);
                addends[i] = Some(addend);
                lows.entry(field.fixup.target).or_default().push(addend);
            }
        }
        for list in lows.values_mut() {
            list.sort_unstable();
            list.dedup();
        }
        // The high parts.
        for (i, field) in fields.iter().enumerate() {
            if part_of(field.mapping) != Some(PartKind::High) {
                continue;
            }
            let f = field.fixup;
            let register = field.word & 0x1F;
            // (Its whole addend, given its low part's.)
            let whole = |low: i64| -> Result<i64, RaiseError> {
                let off = field.value - value_of(field, low)?;
                // (A section offset's high bits wrap at 12 bits.)
                let off = match field.mapping.part {
                    Part::Bits { width, .. } => {
                        let span = 1i64 << width;
                        let o = off.rem_euclid(span);
                        if o >= span / 2 { o - span } else { o }
                    }
                    _ => off,
                };
                Ok(low + off * PAGE)
            };
            let pair = fields[i + 1..]
                .iter()
                .enumerate()
                .take_while(|(_, g)| g.piece == field.piece)
                .find(|(_, g)| {
                    g.fixup.target == f.target
                        && part_of(g.mapping) == Some(PartKind::Low)
                        && (g.word >> 5) & 0x1F == register
                })
                .map(|(j, _)| i + 1 + j);
            let addend = match pair {
                Some(j) => {
                    let addend = whole(addends[j].unwrap_or(0))?;
                    addends[j] = Some(addend);
                    addend
                }
                None => {
                    let mut chosen = None;
                    for &low in lows.get(&f.target).map_or(&[][..], Vec::as_slice) {
                        if whole(low)? == low {
                            chosen = Some(low);
                            break;
                        }
                    }
                    match chosen {
                        Some(a) => a,
                        None => whole(0)?,
                    }
                }
            };
            addends[i] = Some(addend);
        }
        Ok(addends)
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
                certainty: Certainty::Certain,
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
                                certainty: Certainty::Certain,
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
                    let at = root
                        .checked_add(offset & resources::OFFSET_MASK)
                        .ok_or_else(outside)?;
                    if offset & resources::DATA_IS_DIRECTORY != 0 {
                        directories.push((at, depth + 1));
                    } else if let Some(v) = read32(at) {
                        add(at, v, Relation::ImageRelative)?;
                    }
                }
            }
        }

        // The guard tables' entries.
        if let Some(config) = file.load_config() {
            let guard_stride = 4 + u32::try_from(config.guard_table_stride()).unwrap_or(0);
            for (table, count, which) in GUARD_TABLES {
                let (Some(va), Some(n)) = (config.get(table), config.get(count)) else {
                    continue;
                };
                let stride = stride_of(which, guard_stride);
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
    #[allow(clippy::too_many_lines, clippy::too_many_arguments)]
    fn raise(
        self,
        image: model::Image<'data>,
        file: &ImageFile<'data>,
        debug: &Debug<'data>,
        references: Vec<Found>,
        map: &'static RelocationMap,
        isa: AnyIsa,
        hints: &Hints<'_>,
    ) -> Result<Module<'data>, RaiseError> {
        let n = self.pieces.len();
        let (sorts, unsorted_tables) = self.sorted_tables(&image, file);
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
                DebugSymbolKind::Procedure { global, .. }
                | DebugSymbolKind::Data { global, .. } => {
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
                // (A POGO group's end past the image, which a tool that
                // took sections out of it left: from the last piece.)
                let (k, offset) = self
                    .end_place(r.target)
                    .or_else(|| self.past(r.target).filter(|_| r.mapping.is_none()))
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
                // A table's field that names a place inside a table
                // lowering sorts (a POGO group's bounds), or past every
                // piece of its section (a resource's data an image left
                // out): from the piece's start, plus.
                if let Some((k, offset)) = self.rebased(r.target, &sorts, r.mapping.is_none()) {
                    r.target = self.pieces[k].rva;
                    r.addend += i64::from(offset);
                }
                targets.symbol(r.target, r.flags)?
            };
            // (A difference from such a place: from the piece's start, less.)
            if let Some(from) = r.from
                && let Some((k, offset)) = self.rebased(from, &sorts, true)
            {
                r.from = Some(self.pieces[k].rva);
                r.addend -= i64::from(offset);
            }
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
        // The TLS template: its start, and its end (its last piece's start,
        // plus).
        let tls = match self.tls {
            Some((start, end)) => {
                let first = targets.symbol(start, 0)?;
                let (k, offset) = self
                    .end_place(end)
                    .ok_or_else(|| image_error(end, ImageProblem::DirectoryOutside))?;
                let piece = targets.symbol(self.pieces[k].rva, 0)?;
                Some((position(first, 0), position(piece, i64::from(offset))))
            }
            None => None,
        };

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

        // Where control may enter each piece: its anchors but those only
        // data symbols are at (an assembler's table in code).
        let mut entries: Vec<Vec<u32>> = anchors.clone();
        let mut data_only: BTreeMap<(usize, u32), bool> = BTreeMap::new();
        for (s, place) in symbols.iter().zip(&placed) {
            if let Some(place) = *place {
                let data = matches!(
                    s.format,
                    crate::module::SymbolFormat::Pe(SymbolFormat {
                        kind: SymbolKind::Debug(DebugSymbolKind::Data { .. }),
                        ..
                    })
                );
                let e = data_only.entry(place).or_insert(true);
                *e &= data;
            }
        }
        for ((k, offset), data) in data_only {
            if data {
                entries[k].retain(|&o| o != offset);
            }
        }

        // Each piece raised, in parallel.
        let indexes: Vec<usize> = (0..n).collect();
        let raised = turbonop_par::map_balanced(&indexes, 16, |&k| {
            self.raise_piece(
                k,
                &per_piece[k],
                &anchors[k],
                &entries[k],
                first_labels[k],
                map,
                &isa,
                hints,
            )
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
                    pinned: false,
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
                pages_uncrossed: self.pages_uncrossed,
                tls,
                // (Tiers B and C don't find rooms: whatever was there is a
                // piece, and lowering makes none.)
                unsorted_tables,
                thunk_rooms: match self.rooms.found {
                    None if hints.lenient => Some(false),
                    found => found,
                },
            }),
        })
    }

    /// Whether piece `k` is code.
    pub(super) fn is_code(&self, p: &Piece) -> bool {
        p.module.is_some()
            && p.characteristics & (scn::CNT_CODE | scn::MEM_EXECUTE) != 0
            && self.outputs[usize::from(p.output)].characteristics & scn::MEM_EXECUTE != 0
    }

    /// Which pieces are sorted tables: `.pdata` (the exception
    /// directory, all of a piece no contribution covers), and each guard
    /// table that fills a piece; and whether a table isn't one piece (a
    /// PDB's contributions cut it), so that lowering sorts it only piece
    /// by piece.
    fn sorted_tables(
        &self,
        image: &model::Image<'_>,
        file: &ImageFile<'_>,
    ) -> (Vec<Option<Sort>>, bool) {
        let mut sorts = vec![None; self.pieces.len()];
        let mut unsorted = false;
        let mut mark = |rva: u32, size: u32, stride: u32, table: SortedTable, contributed: bool| {
            if rva == 0 || size == 0 {
                return;
            }
            if stride < 4 || !size.is_multiple_of(stride) {
                unsorted = true;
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
            } else {
                unsorted = true;
            }
        };
        let exception = image
            .directories
            .get(directory::EXCEPTION)
            .copied()
            .unwrap_or_default();
        // (x64's entries are 12 bytes; ARM64's 8: the function's start,
        // then its unwind data's RVA or its packed unwind data.)
        let stride = if Machine(image.headers.machine) == Machine::ARM64 {
            8
        } else {
            12
        };
        mark(
            exception.address,
            exception.size,
            stride,
            SortedTable::RuntimeFunctions,
            false,
        );
        if let Some(config) = file.load_config() {
            let guard_stride = 4 + u32::try_from(config.guard_table_stride()).unwrap_or(0);
            for (table, count, which) in GUARD_TABLES {
                let (Some(va), Some(n)) = (config.get(table), config.get(count)) else {
                    continue;
                };
                let stride = stride_of(which, guard_stride);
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
        (sorts, unsorted)
    }

    /// The grouped section's name at `rva`, if the POGO entry gives one.
    fn group_at(&self, rva: u32) -> Option<&'data [u8]> {
        self.groups
            .iter()
            .find(|g| g.0 <= rva && rva - g.0 < g.1)
            .map(|g| g.2)
    }

    /// Piece `k` raised: its contents, its anchors' labels, and the types
    /// the map wouldn't choose.
    #[allow(clippy::too_many_arguments)]
    fn raise_piece(
        &self,
        k: usize,
        references: &[(Found, SymbolId, Option<SymbolId>)],
        anchors: &[u32],
        entries: &[u32],
        first_label: u32,
        map: &'static RelocationMap,
        isa: &AnyIsa,
        hints: &Hints<'_>,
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
                        certainty: r.certainty,
                    });
                }
                None => tables.push((offset, r, symbol, from)),
            }
        }
        if self.is_code(p) && tables.is_empty() && hints.as_data.binary_search(&p.rva).is_err() {
            let section = SectionId(u32::try_from(k).unwrap_or(u32::MAX));
            // (What tiers B and C found to be data in it.)
            let known: Vec<(u32, u32)> = hints
                .data
                .iter()
                .filter(|&&(from, to)| from < p.end() && to > p.rva)
                .map(|&(from, to)| (from.max(p.rva) - p.rva, to.min(p.end()) - p.rva))
                .collect();
            let raise = |more: &[(u32, u32)]| {
                let mut data = known.clone();
                data.extend_from_slice(more);
                data.sort_unstable();
                let mut merged: Vec<(u32, u32)> = Vec::with_capacity(data.len());
                for (from, to) in data {
                    match merged.last_mut() {
                        Some(last) if from <= last.1 => last.1 = last.1.max(to),
                        _ => merged.push((from, to)),
                    }
                }
                let data = &merged[..];
                code::raise(
                    isa,
                    &CodeSection {
                        section,
                        bytes: &bytes,
                        relocations: &located,
                        anchors,
                        first_label,
                        map,
                        data,
                        marks: &[],
                    },
                )
            };
            if let Some(mut raised) = raise(&[]) {
                // (On ARM64, words no flow of control reaches from the
                // piece's start or its symbols (a jump table after a `br`)
                // and words a literal load reads are data, even where they
                // decode as an `ADR` or `ADRP`: raised again, with them as
                // data.)
                if !raised.outside.is_empty() && map.name == "ARM64" {
                    let pools = literal_loads(&bytes);
                    let reached = arm64_reached(&bytes, entries);
                    let mut data: Vec<(u32, u32)> = raised
                        .outside
                        .iter()
                        .flat_map(|&at| {
                            let unreached = !reached.get(at as usize / 4).copied().unwrap_or(true);
                            let pooled = pools
                                .iter()
                                .copied()
                                .filter(move |&(from, to)| from <= at && at < to);
                            unreached.then_some((at, at + 4)).into_iter().chain(pooled)
                        })
                        .collect();
                    data.sort_unstable();
                    let mut merged: Vec<(u32, u32)> = Vec::with_capacity(data.len());
                    for (from, to) in data {
                        match merged.last_mut() {
                            Some(last) if from <= last.1 => last.1 = last.1.max(to),
                            _ => merged.push((from, to)),
                        }
                    }
                    if !merged.is_empty()
                        && let Some(again) = raise(&merged)
                    {
                        raised = again;
                    }
                }
                match raised.outside.first() {
                    Some(&at) if !hints.lenient => {
                        return Err(image_error(p.rva + at, ImageProblem::PcRelativeUnaccounted));
                    }
                    Some(_) => {}
                    None => {
                        return Ok((Contents::Code(raised.code), raised.anchors, raised.choices));
                    }
                }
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
                    certainty: r.certainty,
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
                    certainty: r.certainty,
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
pub(super) const GUARD_TABLES: [(Field, Field, SortedTable); 5] = [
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
    // (x86's SafeSEH table: RVAs, 4 bytes each, never with flags.)
    (
        field::SE_HANDLER_TABLE,
        field::SE_HANDLER_COUNT,
        SortedTable::SafeSehHandlers,
    ),
];

/// A load config table's entries' size: the guard tables' stride (4, and
/// their flags' bytes), but 4 for the SafeSEH table, which has no flags.
pub(super) fn stride_of(table: SortedTable, guard_stride: u32) -> u32 {
    if table == SortedTable::SafeSehHandlers {
        4
    } else {
        guard_stride
    }
}

/// Which words of ARM64 `code` the flow of control reaches from its start
/// and `entries` (its symbols but data's): through each word that falls through, and
/// each direct branch's target in the code. A word reached only through
/// an indirect branch (a jump table's case) isn't.
pub(super) fn arm64_reached(code: &[u8], entries: &[u32]) -> Vec<bool> {
    let words: Vec<u32> = code
        .as_chunks::<4>()
        .0
        .iter()
        .map(|w| u32::from_le_bytes(*w))
        .collect();
    let n = words.len();
    let mut reached = vec![false; n];
    let mut todo: Vec<usize> = core::iter::once(0)
        .chain(entries.iter().map(|&a| a as usize / 4))
        .filter(|&k| k < n)
        .collect();
    let target = |k: usize, field: u32, bits: u32| -> Option<usize> {
        let half = 1i64 << (bits - 1);
        let v = i64::from(field);
        let words = if v >= half { v - 2 * half } else { v };
        usize::try_from(i64::try_from(k).ok()? + words).ok()
    };
    while let Some(k) = todo.pop() {
        if k >= n || reached[k] {
            continue;
        }
        reached[k] = true;
        let w = words[k];
        let (falls, to) = if w & 0x7C00_0000 == 0x1400_0000 {
            // B (a terminator) and BL.
            (w & 0x8000_0000 != 0, target(k, w & 0x03FF_FFFF, 26))
        } else if w & 0xFF00_0010 == 0x5400_0000 || w & 0x7E00_0000 == 0x3400_0000 {
            // B.cond, CBZ, CBNZ.
            (true, target(k, (w >> 5) & 0x7_FFFF, 19))
        } else if w & 0x7E00_0000 == 0x3600_0000 {
            // TBZ, TBNZ.
            (true, target(k, (w >> 5) & 0x3FFF, 14))
        } else if w & 0xFE00_0000 == 0xD600_0000 {
            // BR, RET, ERET... (terminators); BLR falls through.
            ((w >> 21) & 0xF == 1, None)
        } else {
            (true, None)
        };
        if falls {
            todo.push(k + 1);
        }
        if let Some(t) = to {
            todo.push(t);
        }
    }
    reached
}

/// The bytes ARM64 literal loads (`LDR` and `LDRSW` (literal), to a
/// general or a SIMD register) in `code` read: each one's offset range,
/// for every word that decodes as one.
pub(super) fn literal_loads(code: &[u8]) -> Vec<(u32, u32)> {
    let mut out = Vec::new();
    for (k, w) in code.as_chunks::<4>().0.iter().enumerate() {
        let word = u32::from_le_bytes(*w);
        if word & 0x3B00_0000 != 0x1800_0000 {
            continue;
        }
        let size = match (word >> 30, word & 0x0400_0000 != 0) {
            (0 | 2, _) => 4,
            (1, _) => 8,
            (_, true) => 16,
            // (PRFM: no data.)
            _ => continue,
        };
        let imm = i64::from((word >> 5) & 0x7_FFFF);
        let distance = 4 * if imm & 0x4_0000 != 0 {
            imm - 0x8_0000
        } else {
            imm
        };
        let at = i64::try_from(k * 4).unwrap_or(i64::MAX) + distance;
        if let (Ok(from), Ok(to)) = (u32::try_from(at), u32::try_from(at + size)) {
            out.push((from, to));
        }
    }
    out
}

/// A reference to `symbol`'s place, plus `addend`, as an RVA.
fn position(symbol: SymbolId, addend: i64) -> Reference {
    Reference::new(Referent::Symbol(symbol), addend, Relation::ImageRelative)
}

/// Whether `r` is an absolute address (a base relocation's kind).
fn absolute(r: &Found) -> bool {
    r.relation == Relation::Address && r.mapping.is_some_and(is_absolute)
}

/// Whether `mapping` is an absolute address's: a little-endian field
/// that isn't PC-relative (not ARM64's branches and page offsets).
pub(super) fn is_absolute(mapping: &Mapping) -> bool {
    mapping.relation == Relation::Address
        && mapping.after.is_none()
        && matches!(mapping.addend, Addend::Little(_))
}

/// A FIXUP record's field, read.
struct ReadField {
    fixup: Fixup,
    mapping: &'static Mapping,
    /// Its piece.
    piece: usize,
    /// What its field holds, as its type's addend reads it.
    value: i64,
    /// The instruction word at its site (0 where it holds less).
    word: u32,
}

/// Which part of what it points at a field holds, when it holds a part.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum PartKind {
    /// `ADRP`'s page; a section offset's high 12 bits.
    High,
    /// The offset in the page; a section offset's low 12 bits.
    Low,
}

/// Which part `mapping` holds, if it holds a part.
fn part_of(mapping: &Mapping) -> Option<PartKind> {
    match mapping.part {
        Part::Page => Some(PartKind::High),
        Part::PageOffset => Some(PartKind::Low),
        Part::Bits { shift: 12, .. } if !matches!(mapping.addend, Addend::Little(_)) => {
            Some(PartKind::High)
        }
        Part::Bits { shift: 0, .. } if !matches!(mapping.addend, Addend::Little(_)) => {
            Some(PartKind::Low)
        }
        _ => None,
    }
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

/// The fields a base relocation table patches (`HIGHLOW`s and `DIR64`s):
/// (RVA, width), sorted. A table that doesn't read gives what it read.
fn relocation_sites(table: &[u8]) -> Vec<(u32, u32)> {
    let mut sites = Vec::new();
    let mut at = 0usize;
    while let (Some(page), Some(size)) = (u32_at(table, at), u32_at(table, at + 4)) {
        let size = size as usize;
        let Some(entries) = table.get(at + 8..at + size.max(8)) else {
            break;
        };
        for e in entries.as_chunks::<2>().0 {
            let e = u16::from_le_bytes(*e);
            let width = match e >> 12 {
                t if t == u16::from(base_relocation_type::HIGHLOW) => 4,
                t if t == u16::from(base_relocation_type::DIR64) => 8,
                _ => continue,
            };
            sites.push((page.wrapping_add(u32::from(e & 0xFFF)), width));
        }
        if size < 8 {
            break;
        }
        at += size;
    }
    sites.sort_unstable();
    sites
}

/// A page, as base relocations count them.
const PAGE_SIZE: u32 = 0x1000;

/// The little-endian word at `at` in `bytes`.
fn u32_at(bytes: &[u8], at: usize) -> Option<u32> {
    let b = bytes.get(at..at.checked_add(4)?)?;
    Some(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
}

/// The first offset from `at`, on `alignment`, at which none of `places`
/// (offsets and widths, in a piece at `base + offset`) crosses a page: as
/// link.exe moves a piece on (at most a page's worth of tries).
pub(super) fn uncrossed(base: u32, mut at: u32, alignment: u32, places: &[(u32, u32)]) -> u32 {
    let crosses = |at: u32| {
        places
            .iter()
            .any(|&(o, w)| base.wrapping_add(at).wrapping_add(o) % PAGE_SIZE > PAGE_SIZE - w)
    };
    for _ in 0..=PAGE_SIZE / alignment.max(1) {
        if !crosses(at) {
            return at;
        }
        at = align_up(at.saturating_add(1), alignment.max(1));
    }
    at
}

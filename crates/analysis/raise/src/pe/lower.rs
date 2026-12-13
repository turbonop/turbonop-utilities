//! A module raised from an image, lowered back to an image.

use alloc::borrow::Cow;
use alloc::vec;
use alloc::vec::Vec;

use turbonop_coff::section_characteristics as scn;
use turbonop_isa::{Label, Referent, Relation, SectionId};
use turbonop_isa_code::any::{AnyEncode, VisitCode};
use turbonop_isa_code::{AnyCode, DataField};
use turbonop_pe_image::relocation::{base_relocation_table, base_relocation_type};
use turbonop_pe_image::{directory, model};

use super::raise::align_up;
use super::value::{Places, fits, relocation_value};
use super::{DirectoryFormat, OutputContents, PieceFormat, SymbolKind};
use crate::code::{self, KindChoice};
use crate::error::LowerError;
use crate::module::{Contents, Definition, FormatData, Module, SectionFormat, SymbolFormat};
use crate::relocation::{self, Addend, RelocationMap};

/// An image, lowered.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Lowered {
    /// The image file's bytes.
    pub image: Vec<u8>,
    /// Whether the image was signed and lowered changed, so its
    /// certificate was dropped.
    pub certificate_dropped: bool,
    /// Each piece's RVA in it, by the module's section order.
    pub rvas: Vec<u32>,
    /// Each piece's size in it, by the module's section order.
    pub sizes: Vec<u32>,
    /// Where every label is, sorted by label.
    pub labels: Vec<LabelPlace>,
    /// Every reference a linker applies a relocation for, sorted by site:
    /// what a FIXUP record says of it.
    pub relocations: Vec<Relocation>,
    /// The sorted tables whose entries the sort moved: each entry's new
    /// place.
    pub sorted: Vec<SortedPiece>,
}

/// Where a label is in a lowered image.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct LabelPlace {
    /// The label.
    pub label: Label,
    /// Its piece, by the module's section order.
    pub piece: u32,
    /// Its offset there.
    pub offset: u32,
}

/// A relocation a linker would have applied to a lowered image.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Relocation {
    /// The RVA of its field.
    pub site: u32,
    /// Its COFF relocation type.
    pub kind: u16,
    /// The RVA of the symbol it names, without the addend.
    pub target: u32,
    /// What a FIXUP record says of the symbol ([`turbonop_pdb::fixup::flags`]):
    /// a function, or a label.
    pub flags: u16,
    /// Whether it is in code (an instruction's, or data in a code
    /// piece's), rather than data's (where the format's own tables' fields,
    /// which a FIXUP stream doesn't list, are references too).
    pub in_code: bool,
}

/// A sorted table whose entries lowering moved: its piece, its entries'
/// size, and each entry's new index (by its index in the module's bytes).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct SortedPiece {
    /// The piece, by the module's section order.
    pub piece: u32,
    /// Each entry's size.
    pub stride: u32,
    /// Each entry's new index.
    pub order: Vec<u32>,
}

/// A piece, lowered on its own.
struct Out {
    /// Its bytes (none if it is zero-fill), relocations' fields holding
    /// their addends.
    bytes: Vec<u8>,
    size: u32,
    uninitialized: bool,
    /// Its labels' offsets.
    labels: Vec<(Label, u64)>,
    /// Its code's relocations.
    relocations: Vec<code::Lowered>,
}

/// An output section, laid out.
#[derive(Clone, Copy, Debug, Default)]
struct Placed {
    rva: u32,
    extent: u32,
    /// How many bytes from its start the file holds.
    held: u32,
    file_offset: u32,
}

/// Where things are in the new layout.
struct NewPlaces<'a> {
    base: u64,
    sections: &'a [Placed],
}

impl Places for NewPlaces<'_> {
    fn base(&self) -> u64 {
        self.base
    }

    fn section_of(&self, rva: u32) -> Option<(u16, u32)> {
        let k = self
            .sections
            .iter()
            .position(|s| s.rva <= rva && rva < s.rva + s.extent.max(1))?;
        Some((u16::try_from(k + 1).ok()?, self.sections[k].rva))
    }

    fn file_offset(&self, rva: u32) -> Option<u32> {
        let s = self
            .sections
            .iter()
            .find(|s| s.rva <= rva && rva <= s.rva + s.held && s.held != 0)?;
        Some(s.file_offset + (rva - s.rva))
    }
}

/// `module`, raised from an image ([`raise`](super::raise)), as an image:
/// its pieces laid out in order, its code assembled, its references
/// patched, and its derived tables made again. A module raised and not
/// changed lowers to the image it was raised from, byte for byte.
///
/// # Errors
///
/// [`LowerError`]: the module isn't an image's; code doesn't assemble; a
/// reference's referent has no address, or its value doesn't fit its
/// field; or the pieces don't lay out as an image can be.
pub fn lower(module: &Module<'_>) -> Result<Lowered, LowerError> {
    lower_pieces(module, module.sections.len())
}

/// [`lower`], of the module's first `count` sections only: its pieces,
/// when sections that aren't the image's follow them (an
/// [`ImageFunctions`](super::ImageFunctions)' `.debug$S`).
///
/// # Errors
///
/// As [`lower`].
#[allow(clippy::too_many_lines)]
pub fn lower_pieces(module: &Module<'_>, count: usize) -> Result<Lowered, LowerError> {
    let FormatData::Pe(format) = &module.format else {
        return Err(LowerError::Format);
    };
    let map = relocation::coff(module.machine()).ok_or(LowerError::NoMap)?;
    let count = count.min(module.sections.len());
    let pieces: Vec<&PieceFormat<'_>> = module.sections[..count]
        .iter()
        .map(|s| match &s.format {
            SectionFormat::Pe(p) => Ok(p),
            _ => Err(LowerError::Format),
        })
        .collect::<Result<_, _>>()?;

    // Each piece, lowered on its own, in parallel.
    let indexes: Vec<usize> = (0..count).collect();
    let outs =
        turbonop_par::map_balanced(&indexes, 16, |&k| lower_piece(module, k, pieces[k], map));
    let outs: Vec<Out> = outs.into_iter().collect::<Result<_, _>>()?;

    // The layout: each output section after the last, as the format
    // model's `lay_out` places them; each piece at its alignment.
    let image = &format.image;
    let headers = &image.headers;
    let file_alignment = headers.file_alignment;
    let section_alignment = headers.section_alignment;
    let size_of_headers = align_up(
        u32::try_from(image.headers_end()).map_err(|_| LowerError::Layout)?,
        file_alignment,
    )
    .max(headers.size_of_headers);
    let mut placed = vec![Placed::default(); format.outputs.len()];
    let mut piece_rvas = vec![0u32; outs.len()];
    let mut by_output: Vec<Vec<usize>> = vec![Vec::new(); format.outputs.len()];
    for (k, p) in pieces.iter().enumerate() {
        by_output
            .get_mut(usize::from(p.output))
            .ok_or(LowerError::Layout)?
            .push(k);
    }
    let mut address = align_up(size_of_headers, section_alignment);
    let mut offset = size_of_headers;
    let mut relocation_sites: Option<Vec<(u32, u8)>> = None;
    let mut relocations_bytes = Vec::new();
    for (i, output) in format.outputs.iter().enumerate() {
        let (extent, held) = match output.contents {
            OutputContents::Pieces => {
                let mut cursor = address;
                let mut held = 0;
                for &k in &by_output[i] {
                    let rva = align_up(cursor, module.sections[k].alignment);
                    piece_rvas[k] = rva;
                    cursor = rva.checked_add(outs[k].size).ok_or(LowerError::Layout)?;
                    if !outs[k].uninitialized {
                        held = cursor - address;
                    }
                }
                (cursor - address, held)
            }
            OutputContents::BaseRelocations => {
                let sites = absolute_sites(module, &outs, &piece_rvas, map);
                relocations_bytes = base_relocation_table(&sites);
                relocation_sites = Some(sites);
                let size =
                    u32::try_from(relocations_bytes.len()).map_err(|_| LowerError::Layout)?;
                (size, size)
            }
        };
        let raw = align_up(held, file_alignment);
        placed[i] = Placed {
            rva: address,
            extent,
            held,
            file_offset: if raw == 0 { 0 } else { offset },
        };
        offset = offset.checked_add(raw).ok_or(LowerError::Layout)?;
        address = align_up(
            address.checked_add(extent).ok_or(LowerError::Layout)?,
            section_alignment,
        );
    }
    // (The base relocations must come after every absolute reference.)
    if let Some(sites) = &relocation_sites
        && absolute_sites(module, &outs, &piece_rvas, map).len() != sites.len()
    {
        return Err(LowerError::Layout);
    }

    // Where every label and symbol is.
    let mut labels: Vec<(Label, u32)> = Vec::new();
    for (k, out) in outs.iter().enumerate() {
        for &(l, o) in &out.labels {
            labels.push((
                l,
                piece_rvas[k] + u32::try_from(o).map_err(|_| LowerError::Layout)?,
            ));
        }
    }
    labels.sort_unstable_by_key(|l| l.0);
    let label_rva = |l: Label| -> Option<u32> {
        labels
            .binary_search_by_key(&l, |x| x.0)
            .ok()
            .map(|k| labels[k].1)
    };
    let symbol_rvas: Vec<Option<u32>> = module
        .symbols
        .iter()
        .map(|s| match (&s.definition, &s.format) {
            (Definition::Label { label, .. }, _) => label_rva(*label),
            (_, SymbolFormat::Pe(f)) if f.kind == SymbolKind::ImageBase => Some(0),
            (Definition::Absolute(v), _) => u32::try_from(*v).ok(),
            (_, SymbolFormat::Pe(f)) => Some(f.rva),
            _ => None,
        })
        .collect();
    let resolve = |referent: Referent| -> Option<u32> {
        match referent {
            Referent::Symbol(id) => symbol_rvas.get(id.0 as usize).copied().flatten(),
            Referent::Label(l) => label_rva(l),
            Referent::Image => Some(0),
            _ => None,
        }
    };
    let places = NewPlaces {
        base: headers.image_base,
        sections: &placed,
    };

    // Each piece patched (and sorted), in parallel.
    let flags_of = |id: turbonop_isa::SymbolId| -> u16 { fixup_flags(module, id) };
    let patched = turbonop_par::map_balanced(&indexes, 16, |&k| {
        patch(
            module,
            k,
            &outs[k],
            piece_rvas[k],
            pieces[k],
            map,
            &places,
            &resolve,
            &flags_of,
        )
    });
    let patched: Vec<Patched> = patched.into_iter().collect::<Result<_, _>>()?;
    let mut relocations: Vec<Relocation> = Vec::new();
    let mut sorted = Vec::new();
    let mut label_places: Vec<LabelPlace> = Vec::with_capacity(labels.len());
    for (k, (p, out)) in patched.iter().zip(&outs).enumerate() {
        relocations.extend_from_slice(&p.relocations);
        let piece = u32::try_from(k).map_err(|_| LowerError::Layout)?;
        if let Some((stride, order)) = &p.order {
            sorted.push(SortedPiece {
                piece,
                stride: *stride,
                order: order.clone(),
            });
        }
        for &(label, offset) in &out.labels {
            label_places.push(LabelPlace {
                label,
                piece,
                offset: u32::try_from(offset).map_err(|_| LowerError::Layout)?,
            });
        }
    }
    relocations.sort_unstable_by_key(|r| (r.site, r.kind));
    label_places.sort_unstable_by_key(|l| l.label);

    // The sections' bytes.
    let mut new = image.clone();
    for (i, (output, place)) in format.outputs.iter().zip(&placed).enumerate() {
        let data = match output.contents {
            OutputContents::Pieces => {
                let mut data = vec![output.fill; place.held as usize];
                for &k in &by_output[i] {
                    let at = (piece_rvas[k] - place.rva) as usize;
                    let bytes = &patched[k].bytes;
                    if let Some(slot) = data.get_mut(at..at + bytes.len()) {
                        slot.copy_from_slice(bytes);
                    }
                }
                data
            }
            OutputContents::BaseRelocations => core::mem::take(&mut relocations_bytes),
        };
        let s = new.sections.get_mut(i).ok_or(LowerError::Layout)?;
        s.virtual_size = place.extent;
        s.data = Cow::Owned(data);
    }
    let original_sections: Vec<&[u8]> = image.sections.iter().map(|s| &s.data[..]).collect();
    let overlay_before = new.filler.last().map(|f| f.offset);
    new.lay_out().map_err(LowerError::Write)?;
    for (s, p) in new.sections.iter().zip(&placed) {
        if s.virtual_address != p.rva
            || (s.size_of_raw_data != 0 && s.pointer_to_raw_data != p.file_offset)
        {
            return Err(LowerError::Layout);
        }
    }

    // The headers.
    let h = &mut new.headers;
    if let Some(entry) = &format.entry {
        h.address_of_entry_point = resolve(entry.referent)
            .and_then(|rva| u32::try_from(i64::from(rva) + entry.addend).ok())
            .ok_or(LowerError::Layout)?;
    }
    let (mut code, mut initialized, mut uninitialized) = (0u32, 0u32, 0u32);
    let mut base_of_code = None;
    // (Each section's size in memory, file-aligned, as link.exe counts:
    // `.bss` merged into `.data` counts as initialized.)
    for s in &new.sections {
        let size = align_up(s.extent(), file_alignment);
        if s.characteristics & scn::CNT_CODE != 0 {
            code += size;
            base_of_code.get_or_insert(s.virtual_address);
        }
        if s.characteristics & scn::CNT_INITIALIZED_DATA != 0 {
            initialized += size;
        }
        if s.characteristics & scn::CNT_UNINITIALIZED_DATA != 0 {
            uninitialized += size;
        }
    }
    h.size_of_code = code;
    h.size_of_initialized_data = initialized;
    h.size_of_uninitialized_data = uninitialized;
    if let Some(b) = base_of_code {
        h.base_of_code = b;
    }
    let changed = new
        .sections
        .iter()
        .zip(&original_sections)
        .any(|(s, o)| s.data[..] != **o);
    let mut certificate_dropped = false;
    for (index, d) in format.directories.iter().enumerate() {
        let value = match d {
            DirectoryFormat::Kept(d) => *d,
            DirectoryFormat::Range { start, end } => {
                let at = |r: &turbonop_isa::Reference| {
                    resolve(r.referent)
                        .and_then(|rva| u32::try_from(i64::from(rva) + r.addend).ok())
                };
                let (Some(s), Some(e)) = (at(start), at(end)) else {
                    return Err(LowerError::Layout);
                };
                model::Directory {
                    address: s,
                    size: e.checked_sub(s).ok_or(LowerError::Layout)?,
                }
            }
            DirectoryFormat::BaseRelocations => {
                let k = format
                    .outputs
                    .iter()
                    .position(|o| o.contents == OutputContents::BaseRelocations)
                    .ok_or(LowerError::Layout)?;
                model::Directory {
                    address: placed[k].rva,
                    size: placed[k].extent,
                }
            }
            DirectoryFormat::Certificate(d) => {
                if changed {
                    certificate_dropped = true;
                    // (The certificate is the overlay's: dropped with it
                    // from where it starts.)
                    let shift = match (overlay_before, new.filler.last()) {
                        (Some(before), Some(after)) => after.offset.wrapping_sub(before),
                        _ => 0,
                    };
                    let at = (d.address as usize).wrapping_add(shift);
                    new.filler.retain(|f| f.offset < at);
                    model::Directory::default()
                } else {
                    *d
                }
            }
        };
        if let Some(slot) = new.directories.get_mut(index) {
            *slot = value;
        }
    }
    let _ = directory::SECURITY;

    let mut bytes = new.write().map_err(LowerError::Write)?;
    if new.headers.check_sum != 0 {
        let at = new.checksum_offset();
        let sum = model::checksum(&bytes, at);
        bytes[at..at + 4].copy_from_slice(&sum.to_le_bytes());
    }
    Ok(Lowered {
        image: bytes,
        certificate_dropped,
        rvas: piece_rvas,
        sizes: outs.iter().map(|o| o.size).collect(),
        labels: label_places,
        relocations,
        sorted,
    })
}

/// What a FIXUP record says of a reference to `id`: a function, or a
/// `LABEL` symbol (as the record it was raised from said, for a target no
/// symbol of the PDB named), else nothing.
fn fixup_flags(module: &Module<'_>, id: turbonop_isa::SymbolId) -> u16 {
    use turbonop_pdb::fixup::flags;
    match module.symbol(id).map(|s| &s.format) {
        Some(SymbolFormat::Pe(f)) => match f.kind {
            SymbolKind::Target { flags } => flags,
            SymbolKind::Debug(super::DebugSymbolKind::Procedure { .. }) => flags::FUNCTION,
            // (A public's flags: `cvpsfFunction`, 2.)
            SymbolKind::Debug(super::DebugSymbolKind::Public { flags: f }) if f & 2 != 0 => {
                flags::FUNCTION
            }
            _ => 0,
        },
        _ => 0,
    }
}

/// A piece, patched.
struct Patched {
    /// Its bytes.
    bytes: Vec<u8>,
    /// Its references' relocations, at their sites in the image.
    relocations: Vec<Relocation>,
    /// If its entries were sorted, and moved: their size, and each one's
    /// new index.
    order: Option<(u32, Vec<u32>)>,
}

/// Piece `k` lowered on its own: code assembled, its references to other
/// pieces relocations.
fn lower_piece(
    module: &Module<'_>,
    k: usize,
    piece: &PieceFormat<'_>,
    map: &'static RelocationMap,
) -> Result<Out, LowerError> {
    let section = &module.sections[k];
    let id = SectionId(u32::try_from(k).unwrap_or(u32::MAX));
    let too_large = || LowerError::TooLarge { section: id };
    Ok(match &section.contents {
        Contents::Code(code) => {
            let isa = module
                .isa
                .as_ref()
                .ok_or(LowerError::NoInstructionSet { section: id })?;
            let lowered = turbonop_isa_code::any::visit(
                isa,
                LowerCode {
                    code,
                    section: id,
                    map,
                    choices: &piece.kinds,
                },
            )?;
            Out {
                size: u32::try_from(lowered.bytes.len()).map_err(|_| too_large())?,
                bytes: lowered.bytes,
                uninitialized: false,
                labels: lowered.labels,
                relocations: lowered.relocations,
            }
        }
        Contents::Data(data) => Out {
            size: u32::try_from(data.bytes.len()).map_err(|_| too_large())?,
            bytes: data.bytes.clone(),
            uninitialized: false,
            labels: data
                .labels
                .iter()
                .map(|&(l, o)| (l, u64::from(o)))
                .collect(),
            relocations: Vec::new(),
        },
        Contents::Uninitialized(u) => Out {
            bytes: Vec::new(),
            size: u32::try_from(u.size).map_err(|_| too_large())?,
            uninitialized: true,
            labels: u.labels.clone(),
            relocations: Vec::new(),
        },
    })
}

/// Lowers one code piece, on its instruction set.
struct LowerCode<'a> {
    code: &'a AnyCode,
    section: SectionId,
    map: &'static RelocationMap,
    choices: &'a [KindChoice],
}

impl VisitCode for LowerCode<'_> {
    type Output = Result<code::LoweredSection, LowerError>;

    fn visit<I: AnyEncode>(self, isa: &I) -> Self::Output {
        let code = I::code(self.code).ok_or(LowerError::NoInstructionSet {
            section: self.section,
        })?;
        code::lower(isa, code, self.section, self.map, self.choices)
    }
}

/// The sites of every absolute reference, with their base relocation
/// types, sorted.
fn absolute_sites(
    module: &Module<'_>,
    outs: &[Out],
    rvas: &[u32],
    map: &RelocationMap,
) -> Vec<(u32, u8)> {
    let mut sites = Vec::new();
    let kind = |width: u32| match width {
        8 => Some(base_relocation_type::DIR64),
        4 => Some(base_relocation_type::HIGHLOW),
        _ => None,
    };
    for (k, out) in outs.iter().enumerate() {
        for r in &out.relocations {
            if let Some(m) = map.mapping(r.kind)
                && m.relation == Relation::Address
                && m.after.is_none()
                && let Some(t) = kind(m.addend.width())
            {
                sites.push((rvas[k] + r.offset, t));
            }
        }
        if let Contents::Data(data) = &module.sections[k].contents {
            for r in &data.references {
                if r.reference.relation == Relation::Address
                    && let DataField::Width(w) = r.field
                    && let Some(t) = kind(u32::from(w))
                {
                    sites.push((rvas[k] + r.offset, t));
                }
            }
        }
    }
    sites.sort_unstable();
    sites
}

/// Piece `k`'s bytes, every reference's field written for the new
/// layout, and its entries sorted if it is a sorted table.
#[allow(clippy::too_many_arguments)]
fn patch(
    module: &Module<'_>,
    k: usize,
    out: &Out,
    rva: u32,
    piece: &PieceFormat<'_>,
    map: &RelocationMap,
    places: &NewPlaces<'_>,
    resolve: &(impl Fn(Referent) -> Option<u32> + Sync),
    flags_of: &(impl Fn(turbonop_isa::SymbolId) -> u16 + Sync),
) -> Result<Patched, LowerError> {
    let section = SectionId(u32::try_from(k).unwrap_or(u32::MAX));
    let mut bytes = out.bytes.clone();
    let mut relocations = Vec::with_capacity(out.relocations.len());
    let symbol_rva = |id: turbonop_isa::SymbolId| resolve(Referent::Symbol(id));
    for r in &out.relocations {
        let failed = || LowerError::Value {
            section,
            offset: u64::from(r.offset),
        };
        let mapping = map.mapping(r.kind).ok_or_else(failed)?;
        let field = bytes.get_mut(r.offset as usize..).ok_or_else(failed)?;
        let addend = mapping.addend.read(field).ok_or_else(failed)?;
        let target = symbol_rva(r.symbol).ok_or_else(failed)?;
        let value = relocation_value(mapping, target, rva + r.offset, places)
            .ok_or_else(failed)?
            .wrapping_add(addend);
        let Addend::Little(width) = mapping.addend else {
            return Err(failed());
        };
        if !fits(value, u32::from(width)) {
            return Err(failed());
        }
        field[..usize::from(width)].copy_from_slice(&value.to_le_bytes()[..usize::from(width)]);
        relocations.push(Relocation {
            site: rva + r.offset,
            kind: r.kind,
            target,
            flags: flags_of(r.symbol),
            in_code: true,
        });
    }
    if let Contents::Data(data) = &module.sections[k].contents {
        for r in &data.references {
            let failed = || LowerError::Value {
                section,
                offset: u64::from(r.offset),
            };
            let (width, relative) = match r.field {
                DataField::Width(w) => (u32::from(w), false),
                DataField::Relative(w) => (u32::from(w), true),
                DataField::Instruction(_) => return Err(failed()),
            };
            let target = i64::from(resolve(r.reference.referent).ok_or_else(failed)?);
            let site = i64::from(rva + r.offset);
            let base = i64::try_from(places.base).map_err(|_| failed())?;
            let point = target.wrapping_add(r.reference.addend);
            let value = match (r.reference.relation, relative) {
                (Relation::Address, false) => base.wrapping_add(point),
                (Relation::Address, true) => point - (site + i64::from(width)),
                (Relation::ImageRelative, false) => point,
                (Relation::SectionRelative, false) => {
                    let (_, start) = places
                        .section_of(u32::try_from(target).map_err(|_| failed())?)
                        .ok_or_else(failed)?;
                    point - i64::from(start)
                }
                (Relation::SectionIndex, false) => {
                    let (index, _) = places
                        .section_of(u32::try_from(target).map_err(|_| failed())?)
                        .ok_or_else(failed)?;
                    i64::from(index) + r.reference.addend
                }
                (Relation::Difference(other), false) => {
                    point - i64::from(resolve(other).ok_or_else(failed)?)
                }
                (Relation::FileOffset, false) => i64::from(
                    places
                        .file_offset(u32::try_from(point).map_err(|_| failed())?)
                        .ok_or_else(failed)?,
                ),
                _ => return Err(failed()),
            };
            if !fits(value, width) {
                return Err(failed());
            }
            let at = r.offset as usize;
            bytes
                .get_mut(at..at + width as usize)
                .ok_or_else(failed)?
                .copy_from_slice(&value.to_le_bytes()[..width as usize]);
            // Its relocation, if it has a type: the FIXUP stream's, where
            // the stream gave another than the map's first.
            let kind = piece
                .kinds
                .iter()
                .find(|c| c.label.is_none() && c.offset == r.offset)
                .map(|c| c.kind)
                .or_else(|| {
                    map.kind(r.field, r.reference.relation, r.reference.part)
                        .map(|m| m.kind)
                });
            if let (Some(kind), Referent::Symbol(id)) = (kind, r.reference.referent) {
                relocations.push(Relocation {
                    site: rva + r.offset,
                    kind,
                    target: u32::try_from(target).map_err(|_| failed())?,
                    flags: flags_of(id),
                    in_code: matches!(module.sections[k].kind, crate::SectionKind::Code),
                });
            }
        }
    }
    let mut order = None;
    if let Some(sort) = piece.sort {
        let stride = sort.stride as usize;
        if stride < 4 {
            return Err(LowerError::Layout);
        }
        // A table whose entries are 5 bytes may end in padding; it stays.
        let whole = bytes.len() - bytes.len() % stride;
        let mut entries: Vec<(usize, &[u8])> = bytes[..whole].chunks(stride).enumerate().collect();
        entries.sort_by_key(|e| u32::from_le_bytes([e.1[0], e.1[1], e.1[2], e.1[3]]));
        if entries.iter().enumerate().any(|(i, e)| i != e.0) {
            // Each entry's new index, and its references with it.
            let mut new_index = vec![0u32; entries.len()];
            for (i, e) in entries.iter().enumerate() {
                new_index[e.0] = u32::try_from(i).map_err(|_| LowerError::Layout)?;
            }
            for r in &mut relocations {
                let at = (r.site - rva) as usize;
                if at < whole {
                    let to = new_index[at / stride] as usize * stride + at % stride;
                    r.site = rva + u32::try_from(to).map_err(|_| LowerError::Layout)?;
                }
            }
            relocations.sort_unstable_by_key(|r| r.site);
            order = Some((sort.stride, new_index));
        }
        let mut sorted: Vec<u8> = entries.iter().flat_map(|e| e.1.iter().copied()).collect();
        sorted.extend_from_slice(&bytes[whole..]);
        bytes = sorted;
    }
    Ok(Patched {
        bytes,
        relocations,
        order,
    })
}
